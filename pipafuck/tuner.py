"""Подбор: пресеты Flowseal + генетический поиск новых стратегий + пары «стратегия × DNS» + донастройка под симптомы."""
import os
import random
import threading
import time

from . import bundle, config, genome, probe, tgproxy, winws

TARGET = 86
MAX_ROUNDS = 6
EVO_PER_ROUND = 10
EVO_BUDGET_SEC = 15 * 60


class Cancelled(Exception):
    pass


def fmt_groups(per):
    return " · ".join("%s %d%%" % (probe.TITLES[g], per[g]) for g in probe.GROUPS)


class Tuner:
    def __init__(self):
        self.busy = False
        self.cancelled = False
        self.progress = ""
        self.done = 0
        self.total = 0
        self.log_lines = []
        self.log_seq = 0
        self._lock = threading.Lock()
        self._service_was = False
        self._seen_errors = set()

    # ------------------------------------------------------------ вспомогательное
    def log(self, text):
        with self._lock:
            self.log_lines.append("%s  %s" % (time.strftime("%H:%M:%S"), text))
            self.log_seq += 1
            del self.log_lines[:-300]

    def set_progress(self, text, done=0, total=0):
        self.progress, self.done, self.total = text, done, total

    def status(self, text):
        config.update(last_status="%s — %s" % (time.strftime("%d.%m %H:%M"), text))
        self.log(text)

    def cancel(self):
        if self.busy:
            self.cancelled = True
            self.set_progress("Останавливаю…")

    def _check(self):
        if self.cancelled:
            raise Cancelled()

    def run_job(self, fn, *args):
        """Запускает задачу в защищённом режиме (один подбор одновременно)."""
        if self.busy:
            return False
        self.busy, self.cancelled = True, False
        threading.Thread(target=self._job, args=(fn,) + args, daemon=True).start()
        return True

    def _job(self, fn, *args):
        try:
            fn(*args)
        except Cancelled:
            self.status("Подбор остановлен")
            self._start_best_quiet()
        except Exception as e:  # noqa: BLE001
            self.status("Ошибка: %s" % e)
            self._start_best_quiet()
        finally:
            self.busy = False
            self.set_progress("")

    # ------------------------------------------------------------ подготовка
    def _prepare(self):
        root = bundle.current_root()
        if not root:
            self.set_progress("Скачиваю пакет zapret…")
            self.log("Скачиваю последний пакет zapret (Flowseal)…")
            root, tag = bundle.download_latest(lambda d, t: self.set_progress("Скачиваю пакет zapret…", d, t))
            self.log("Установлен пакет %s" % tag)
        cfg = config.load()
        created = bundle.ensure_user_lists(root)
        if created:
            self.log("Созданы служебные списки (как делает service.bat): %s" % ", ".join(created))
        bundle.ensure_telegram_rules(root, False)   # свои правила Telegram убираем: они мешают tg-ws-proxy и ничего не дают
        for problem in bundle.check_files(root):
            self.log("⚠ %s" % problem)
        if not winws.bfe_running():
            self.log("⚠ Служба Base Filtering Engine (BFE) не запущена — без неё обход не работает")
        if winws.ensure_tcp_timestamps():
            self.log("Включены TCP timestamps (нужны стратегиям с tcp_ts/fooling=ts)")
        if winws.service_running():
            self.log("Остановлена служба zapret (чтобы не мешала проверкам)")
            winws.stop_service()
        winws.kill_winws()
        if winws.cleanup_windivert():
            self.log("Удалена зависшая служба WinDivert")
        return root

    def _start_best_quiet(self):
        try:
            self.start_best()
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------ DNS
    def _dns_context(self, cur_dns=None):
        iface = winws.primary_iface()
        cur = cur_dns if cur_dns is not None else (winws.get_dns(iface) if iface else [])
        self.set_progress("Проверяю DNS-серверы…")
        rank = probe.dns_rank(cur)
        servers = [s for s, _ in rank]
        return iface, cur, rank, servers

    def _apply_dns(self, iface, servers):
        if not iface or not servers:
            return False
        cfg = config.load()
        if cfg.get("prev_dns") is None:
            config.update(prev_dns={"iface": iface, "servers": winws.get_dns(iface)})
        ok, out = winws.set_dns(iface, servers[:2])
        if not ok:
            self.log("Не удалось сменить DNS: %s" % out.strip()[:200])
        return ok

    def restore_dns(self):
        prev = config.load().get("prev_dns")
        if not prev:
            self.log("Прежний DNS не сохранялся")
            return
        if prev["servers"]:
            winws.set_dns(prev["iface"], prev["servers"])
        else:
            winws.reset_dns(prev["iface"])
        config.update(prev_dns=None)
        self.log("DNS возвращён как был: %s" % (", ".join(prev["servers"]) or "автоматически"))

    # ------------------------------------------------------------ запуск/остановка обхода
    def start_best(self):
        root = bundle.current_root()
        best = config.load().get("best")
        if not root or not best:
            return False
        winws.kill_winws()
        proc = winws.start_winws(root, best["args"], detached=True)
        if proc is None:
            self.log("Обход не запустился — %s" % (winws.LAST_ERROR or "причина неизвестна"))
        return proc is not None

    def stop(self):
        winws.kill_winws()

    def apply(self, name, args, dns, second_dns=None):
        """Сохраняет лучшую пару, меняет DNS системы и запускает обход. True, если всё применилось."""
        config.update(best={"name": name, "args": args, "dns": dns})
        ok_dns = True
        if dns:
            iface = winws.primary_iface()
            servers = [dns] + ([second_dns] if second_dns and second_dns != dns else [])
            ok_dns = self._apply_dns(iface, servers)
        ok_run = self.start_best()
        return ok_dns and ok_run

    # ------------------------------------------------------------ замер стратегии
    def _start_logged(self, root, args, name):
        proc = winws.start_winws(root, args)
        if proc is None:
            winws.kill_winws()
            err = winws.LAST_ERROR or "причина неизвестна"
            key = err[:120]
            if key not in self._seen_errors:       # одинаковую ошибку выводим один раз
                self._seen_errors.add(key)
                self.log("%s: движок не запустился — %s" % (name, err))
            else:
                self.log("%s: не запустился (та же причина)" % name)
        return proc

    def _measure_strategy(self, root, args, resolved, name="?"):
        proc = self._start_logged(root, args, name)
        if proc is None:
            return None
        try:
            return probe.measure(resolved)
        finally:
            winws.kill_winws()

    @staticmethod
    def _rank(entries, reach):
        """entries: [dict(name,args,dns,m)] → отсортированы лучшие первыми, у каждого добавлены per/total/ms."""
        for e in entries:
            e["per"], e["total"], e["ms"] = probe.group_scores(e["m"], reach)
        return sorted(entries, key=lambda e: (-e["total"], e["ms"]))

    # ------------------------------------------------------------ основной подбор
    def tune(self, full=True):
        root = self._prepare()
        cfg = config.load()
        errors = []
        strategies = bundle.load_strategies(root, errors)
        if bundle.IGNORED_VARS:
            self.log("Опциональные переменные пресетов считаются пустыми: %s" %
                     ", ".join("%" + v + "%" for v in sorted(bundle.IGNORED_VARS)))
        for e in errors[:6]:
            self.log("Пресет пропущен — %s" % e)
        if not strategies:
            raise RuntimeError("Не удалось разобрать ни один пресет general*.bat. %s" % ("; ".join(errors[:3]) or ""))
        self.log("Найдено пресетов: %d" % len(strategies))
        best_cfg = cfg.get("best")
        if not full and cfg.get("top"):
            names = {t["name"] for t in cfg["top"]} | ({best_cfg["name"]} if best_cfg else set())
            quick = [s for s in strategies if s["name"] in names]
            strategies = quick or strategies
        self._check()

        iface, cur_dns, rank, servers = self._dns_context()
        if servers:
            self.log("Рабочих DNS: %d, быстрейшие: %s" % (len(servers), ", ".join("%s (%d мс)" % r for r in rank[:3])))
        dns_list = servers[:8] or [None]
        base_dns = next((c for c in cur_dns if c in servers), dns_list[0])
        if base_dns not in dns_list and base_dns is not None:
            dns_list.append(base_dns)
        self._check()

        hosts = probe.all_hosts()
        self.set_progress("Резолвлю адреса…")
        resolved = {d: probe.resolve_many(d, hosts) for d in dns_list}

        self.set_progress("Замер без обхода…")
        m0 = probe.measure(resolved[base_dns])
        self.log("Без обхода открывается %d из %d целей" % (sum(1 for ok, _ in m0.values() if ok), len(m0)))
        self._check()

        # ---- этап 1: пресеты на одном DNS
        stage1, tried = [], set()
        for i, s in enumerate(strategies):
            self._check()
            self.set_progress("Стратегия %d из %d: %s" % (i + 1, len(strategies), s["name"]), i, len(strategies))
            m = self._measure_strategy(root, s["args"], resolved[base_dns], s["name"])
            tried.add(tuple(s["args"]))
            if m is None:
                continue
            stage1.append({"name": s["name"], "args": s["args"], "dns": base_dns, "m": m, "bat": s.get("bat"), "ws": s.get("ws")})
        if not stage1:
            raise RuntimeError("Движок не запускается ни с одним пресетом. Последняя причина: %s. Проверьте права администратора и антивирус (WinDivert)." % (winws.LAST_ERROR or "неизвестна"))
        reach = probe.reach_of([m0] + [e["m"] for e in stage1])
        ranked = self._rank(stage1, reach)
        self.log("Лучшая на этапе 1: %s — %d%% (%s)" % (ranked[0]["name"], ranked[0]["total"], fmt_groups(ranked[0]["per"])))

        # ---- этап 1б: режимы YouTube WS (профиль для googlevideo) для трёх лучших пресетов
        ws_tries = [e for e in ranked if e.get("bat")][:3]
        for i, e in enumerate(ws_tries):
            for mode in [m for m in bundle.WS_MODES if m != e.get("ws")]:
                self._check()
                self.set_progress("YouTube WS: %s [%s]" % (e["name"], mode), i, len(ws_tries))
                args = bundle.parse_bat(os.path.join(root, e["bat"]), root, None, mode)
                if not args or tuple(args) in tried:
                    continue
                tried.add(tuple(args))
                m = self._measure_strategy(root, args, resolved[base_dns], "%s [%s]" % (e["name"], mode))
                if m is not None:
                    stage1.append({"name": "%s [%s]" % (e["name"].split(" [")[0], mode), "args": args, "dns": base_dns,
                                   "m": m, "bat": e["bat"], "ws": mode})
        reach = probe.reach_of([m0] + [e["m"] for e in stage1])
        ranked = self._rank(stage1, reach)

        # ---- этап 2 (раунды 2+): генетический поиск, если ниже цели
        pool = genome.build_pool(strategies)
        started = time.time()
        rnd_no, stale, best_total = 1, 0, ranked[0]["total"]
        allr = list(ranked)
        while best_total < TARGET and rnd_no < MAX_ROUNDS and stale < 2 and time.time() - started < EVO_BUDGET_SEC:
            self._check()
            rnd_no += 1
            parents = [(e["args"], e["total"]) for e in self._rank(allr, reach)[:6]]
            fresh = genome.generate(parents, pool, tried, EVO_PER_ROUND)
            if not fresh:
                break
            self.log("Раунд %d: лучшее %d%% < %d%% — придумываю %d новых стратегий" % (rnd_no, best_total, TARGET, len(fresh)))
            batch = []
            for i, args in enumerate(fresh):
                self._check()
                self.set_progress("Раунд %d (поиск): стратегия %d из %d" % (rnd_no, i + 1, len(fresh)), i, len(fresh))
                tried.add(tuple(args))
                m = self._measure_strategy(root, args, resolved[base_dns], "gen-%d-%d" % (rnd_no, i + 1))
                if m is not None:
                    batch.append({"name": "gen-%d-%d" % (rnd_no, i + 1), "args": args, "dns": base_dns, "m": m})
            reach = probe.reach_of([m0] + [e["m"] for e in allr + batch])
            allr = self._rank(allr + batch, reach)
            nb = allr[0]["total"]
            stale = 0 if nb > best_total else stale + 1
            best_total = max(best_total, nb)

        # ---- финал: лучшие × несколько DNS
        finalists = allr[:3]
        if best_cfg and all(f["args"] != best_cfg["args"] for f in finalists):
            finalists.append({"name": best_cfg["name"], "args": best_cfg["args"], "dns": None, "m": {}})
        dns_final = dns_list[:5]
        final = []
        for i, f in enumerate(finalists):
            self._check()
            self.set_progress("Финал: стратегия %d из %d × %d DNS" % (i + 1, len(finalists), len(dns_final)), i, len(finalists))
            proc = self._start_logged(root, f["args"], f["name"])
            if proc is None:
                continue
            try:
                for d in dns_final:
                    self._check()
                    final.append({"name": f["name"], "args": f["args"], "dns": d, "m": probe.measure(resolved[d])})
            finally:
                winws.kill_winws()
        if not final:
            raise RuntimeError("Финальная проверка не удалась")
        reach = probe.reach_of([m0] + [e["m"] for e in allr + final])
        final = self._rank(final, reach)
        best = final[0]

        top = []
        for e in final + allr:
            if e["name"] not in [t["name"] for t in top]:
                top.append({"name": e["name"], "args": e["args"]})
        config.update(top=top[:6], last_matrix="\n".join(
            "• %d%% · %s · DNS %s" % (e["total"], e["name"], e["dns"] or "системный") for e in final[:3]))

        unreachable = len(m0) - len(reach)
        note = ", недоступно ни с чем: %d" % unreachable if unreachable > 0 else ""
        tail = "" if best["total"] >= TARGET else ", цель %d%% не достигнута" % TARGET
        second = next((d for d in dns_final if d != best["dns"]), None)
        ok = self.apply(best["name"], best["args"], best["dns"], second)
        self.status("%s: %s, итог %d%% (%s), DNS %s, проверено стратегий: %d%s%s" % (
            "ПРИМЕНЕНО" if ok else "НЕ УДАЛОСЬ ПРИМЕНИТЬ", best["name"], best["total"], fmt_groups(best["per"]),
            best["dns"] or "системный", len(tried), note, tail))

    # ------------------------------------------------------------ Telegram (отдельный локальный прокси)
    def tg_start(self):
        if not tgproxy.installed():
            self.set_progress("Скачиваю TG WS Proxy…")
            self.log("Скачиваю tg-ws-proxy (Flowseal, лицензия MIT)…")
            tgproxy.download(lambda d, t: self.set_progress("Скачиваю TG WS Proxy…", d, t))
            self.log("TG WS Proxy сохранён: %s" % tgproxy.exe_path())
        if tgproxy.running():
            self.log("TG WS Proxy уже запущен (значок в трее, возле часов)")
        else:
            tgproxy.start()
            self.log("TG WS Proxy запущен")
        cfg = tgproxy.read_config(wait=8)
        if cfg:
            self.log("Прокси слушает %s:%s (MTProto). Подключить Telegram: правый клик по значку TG WS Proxy в трее → "
                     "«Открыть в Telegram» (или кнопка в окне первого запуска)." % (cfg.get("host", "127.0.0.1"), cfg.get("port", 1443)))
        else:
            self.log("Окно/значок TG WS Proxy должны появиться в трее. Если ничего нет — антивирус мог заблокировать exe "
                     "(он собран PyInstaller и часто даёт ложные срабатывания). Файл: %s" % tgproxy.exe_path())
        self.status("Telegram: прокси запущен — подключите Telegram через значок в трее («Открыть в Telegram»)")

    def tg_stop(self):
        tgproxy.stop()
        self.log("TG WS Proxy остановлен")

    def check_telegram(self):
        self.set_progress("Проверяю доступ к серверам Telegram (WebSocket)…")
        res = tgproxy.check_ws(None)
        ok = [h for h, c in res.items() if c == 101]
        for h, c in res.items():
            meaning = {101: "WebSocket доступен", 302: "WS закрыт (302) — прокси переключится на запасной путь"}.get(
                c, "нет ответа" if c is None else "код %s" % c)
            self.log("%s: %s" % (h, meaning))
        if ok:
            self.status("Telegram: WebSocket-доступ есть на %d из %d серверов — tg-ws-proxy должен работать" % (len(ok), len(res)))
        elif any(c is not None for c in res.values()):
            self.status("Telegram: серверы отвечают, но WebSocket закрыт — прокси будет работать через запасной путь (медленнее)")
        else:
            self.status("Telegram: серверы kws*.web.telegram.org недоступны напрямую. Запустите подбор (обход) и повторите проверку")

    # ------------------------------------------------------------ только DNS
    def tune_dns(self):
        iface, cur, rank, servers = self._dns_context()
        if not rank:
            self.status("DNS: ни один сервер не ответил")
            return
        top3 = ", ".join("%s %d мс" % r for r in rank[:3])
        best = rank[0]
        cur_ms = next((ms for s, ms in rank if s in cur), None)
        if cur_ms is not None and cur_ms <= best[1] * 1.3 + 10:
            self.status("DNS без изменений (%s)" % top3)
            return
        ok = self._apply_dns(iface, [rank[0][0], rank[1][0] if len(rank) > 1 else rank[0][0]])
        cfg = config.load()
        if cfg.get("best"):
            cfg["best"]["dns"] = rank[0][0]
            config.save(cfg)
        self.status("DNS %s: %s (%s)" % ("ПРИМЕНЁН" if ok else "НЕ ПРИМЕНЁН", rank[0][0], top3))

    # ------------------------------------------------------------ донастройка под симптом
    @staticmethod
    def _problem_key(kind, r):
        if kind == "forever":
            return (-(r["ok"] // 5), r["median"])
        if kind == "stutter":
            return (-(r["ok"] // 5), r["stalls"], r["p90"])
        return (0 if r["ok"] >= 90 else 1, -r["mbps"], -r["ok"])

    @staticmethod
    def _improved(kind, n, b):
        if kind == "forever":
            return n["ok"] >= b["ok"] + 5 or (n["ok"] >= b["ok"] - 2 and n["median"] * 100 <= b["median"] * 75)
        if kind == "stutter":
            return n["ok"] >= b["ok"] + 3 or (n["ok"] >= b["ok"] - 2 and (n["stalls"] < b["stalls"] or n["p90"] * 100 <= b["p90"] * 75))
        return (n["ok"] >= 90 and b["ok"] < 90) or (n["ok"] >= b["ok"] - 5 and n["mbps"] > 0.3 and n["mbps"] >= b["mbps"] * 1.2)

    @staticmethod
    def _describe(kind, r):
        if kind == "forever":
            return "успех %d%%, отклик %d мс" % (r["ok"], r["median"])
        if kind == "stutter":
            return "стабильность %d%%, подвисаний %d, p90 %d мс" % (r["ok"], r["stalls"], r["p90"])
        return "≈%.1f Мбит/с, успех %d%%" % (r["mbps"], r["ok"])

    def problem(self, kind):
        titles = {"forever": "Грузится вечно", "stutter": "Идёт рывками", "highq": "Тормозит в высоком качестве"}
        title = "«%s»" % titles[kind]
        root = self._prepare()
        cfg = config.load()
        best_cfg = cfg.get("best")
        strategies = bundle.load_strategies(root)
        iface, cur_dns, rank, servers = self._dns_context()
        dns_list = servers[:6] or [None]
        base_dns = (best_cfg or {}).get("dns") if (best_cfg or {}).get("dns") in dns_list else dns_list[0]
        hosts = list(dict.fromkeys(probe.VIDEO_HOSTS + [probe.IMG_HOST]))
        resolved = {d: probe.resolve_many(d, hosts) for d in dns_list}
        self._check()

        pool_args = []
        if best_cfg:
            pool_args.append({"name": best_cfg["name"], "args": best_cfg["args"]})
        pool_args += cfg.get("top", [])
        known = {tuple(p["args"]) for p in pool_args}
        gpool = genome.build_pool(strategies)
        fresh = genome.generate([(p["args"], 50) for p in pool_args], gpool, known, 8)
        cands = (pool_args + [{"name": "gen-%d" % (i + 1), "args": a} for i, a in enumerate(fresh)])
        if not cands:
            cands = strategies[:10]
        seen, uniq = set(), []
        for c in cands:
            if tuple(c["args"]) not in seen:
                seen.add(tuple(c["args"]))
                uniq.append(c)
        cands = uniq[:20]

        res1 = []
        for i, c in enumerate(cands):
            self._check()
            self.set_progress("%s: проверяю вариант %d из %d" % (title, i + 1, len(cands)), i, len(cands))
            proc = self._start_logged(root, c["args"], c["name"])
            if proc is None:
                continue
            try:
                r = probe.probe_problem(kind, resolved[base_dns])
            finally:
                winws.kill_winws()
            res1.append({"name": c["name"], "args": c["args"], "dns": base_dns, "r": r})
        if not res1:
            raise RuntimeError("%s: проверка не удалась" % title)
        res1.sort(key=lambda e: self._problem_key(kind, e["r"]))

        finalists = res1[:4]
        if best_cfg and all(f["args"] != best_cfg["args"] for f in finalists):
            cur = next((e for e in res1 if e["args"] == best_cfg["args"]), None)
            if cur:
                finalists.append(cur)
        res2 = []
        for i, f in enumerate(finalists):
            self._check()
            self.set_progress("%s, финал: стратегия %d из %d × %d DNS" % (title, i + 1, len(finalists), len(dns_list)), i, len(finalists))
            proc = self._start_logged(root, f["args"], f["name"])
            if proc is None:
                continue
            try:
                for d in dns_list:
                    self._check()
                    res2.append({"name": f["name"], "args": f["args"], "dns": d, "r": probe.probe_problem(kind, resolved[d])})
            finally:
                winws.kill_winws()
        measured = res2 or res1
        measured.sort(key=lambda e: self._problem_key(kind, e["r"]))
        best = measured[0]
        base = next((e for e in measured if best_cfg and e["args"] == best_cfg["args"] and e["dns"] == best_cfg.get("dns")), None) \
            or next((e for e in res1 if best_cfg and e["args"] == best_cfg["args"]), None)

        config.update(top=([{"name": best["name"], "args": best["args"]}] +
                           [t for t in cfg.get("top", []) if t["args"] != best["args"]])[:6],
                      last_matrix="\n".join("• %s · %s · DNS %s" % (self._describe(kind, e["r"]), e["name"], e["dns"] or "системный")
                                            for e in measured[:3]))
        if base is not None and not self._improved(kind, best["r"], base["r"]):
            self.status("%s: текущий вариант уже лучший (%s). Скорее всего, причина не в стратегии (провайдер, Wi-Fi, сам ПК)." % (
                title, self._describe(kind, base["r"])))
            self._start_best_quiet()
            return
        if best["r"]["ok"] < 40:
            self.status("%s: ничего подходящего (лучшее: %s)" % (title, self._describe(kind, best["r"])))
            self._start_best_quiet()
            return
        second = next((d for d in dns_list if d != best["dns"]), None)
        ok = self.apply(best["name"], best["args"], best["dns"], second)
        before = self._describe(kind, base["r"]) if base else "нет замера"
        self.status("%s: %s — было [%s] → стало [%s], DNS %s" % (
            title, "ПРИМЕНЕНО" if ok else "НЕ УДАЛОСЬ ПРИМЕНИТЬ", before, self._describe(kind, best["r"]), best["dns"] or "системный"))
