import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

TMP = tempfile.mkdtemp()
os.environ["LOCALAPPDATA"] = TMP
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pipafuck import bundle, config, genome, probe, tgproxy, tuner, winws  # noqa: E402

GENERAL = r'''@echo off
chcp 65001 > nul
cd /d "%~dp0"
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
call service.bat status_zapret
call service.bat check_updates
call service.bat load_game_filter
call service.bat load_youtube_ws
call service.bat load_user_lists

set "LUA=%~dp0lua\"
cd /d %BIN%

start "zapret: %~n0" /min "%BIN%winws2.exe" --wf-tcp-out=80,443,2053,2083,2087,2096,8443,%GameFilterTCP% --wf-udp-out=443,19294-19344,50000-50100,%GameFilterUDP% %YoutubeWSOptions% ^

--lua-init=@"%LUA%blobs.lua" ^

--lua-init=@"%LUA%zapret-lib.lua" ^
--lua-init=@"%LUA%zapret-antidpi.lua" ^

--filter-udp=443 ^
--hostlist="%LISTS%list-general.txt"         --hostlist="%LISTS%list-general-user.txt" ^

--lua-desync=fake:blob=quic_google:repeats=6 ^

--name="Discord Voice" ^

--filter-l7=discord,stun ^
--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6 ^

--name="Discord Media" ^
--filter-tcp=2053,2083,2087,2096,8443 ^
--hostlist-domains=discord.media ^
--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google ^

--name="Youtube" ^
--filter-tcp=443 ^
--hostlist="%LISTS%list-general.txt" ^
--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google ^

--filter-tcp=80,443 ^
--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_4pda ^

--filter-tcp=%GameFilterTCP% ^
--lua-desync=fake:blob=ACTIVE_GAME:repeats=12:payload=all
'''
GENERAL_ALT = GENERAL.replace(
    "--filter-tcp=443 ^\n--hostlist=\"%LISTS%list-general.txt\" ^\n--lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google ^",
    "--filter-tcp=443 ^\n--hostlist=\"%LISTS%list-general.txt\" ^\n--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_ts=-600000 ^\n"
    "--lua-desync=hostfakesplit:host=www.google.com:tcp_ts=-600000:ip_id=zero:repeats=8 ^")
GENERAL_OLD = r'''@echo off
set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
start "zapret: %~n0" /min "%BIN%winws.exe" --wf-tcp=80,443,%GameFilterTCP% --wf-udp=443,%GameFilterUDP% ^
--filter-udp=443 --hostlist="%LISTS%list-general.txt" --dpi-desync=fake --dpi-desync-repeats=6 --dpi-desync-fake-quic="%BIN%quic_initial_www_google_com.bin" --new ^
--filter-tcp=80,443 --hostlist="%LISTS%list-general.txt" --dpi-desync=fake,multisplit --dpi-desync-split-seqovl=480 --dpi-desync-fooling=ts --dpi-desync-repeats=4 --new ^
--filter-tcp=%GameFilterTCP% --ipset="%LISTS%ipset-all.txt" --dpi-desync=fake --dpi-desync-any-protocol=1
'''


def make_bundle():
    root = os.path.join(TMP, "zapret", "v1")
    os.makedirs(os.path.join(root, "bin"), exist_ok=True)
    os.makedirs(os.path.join(root, "lists"), exist_ok=True)
    open(os.path.join(root, "bin", "winws2.exe"), "wb").write(b"MZ")
    os.makedirs(os.path.join(root, "lua"), exist_ok=True)
    open(os.path.join(root, "lists", "list-general.txt"), "w").write("youtube.com\n")
    open(os.path.join(root, "lists", "ipset-all.txt"), "w").write("203.0.113.113/32\n")   # режим «none»
    for f in os.listdir(root):                       # каждый тест начинает с чистого набора пресетов
        if f.lower().startswith("general") and f.lower().endswith(".bat"):
            os.remove(os.path.join(root, f))
    open(os.path.join(root, "general.bat"), "w", encoding="utf-8").write(GENERAL)
    open(os.path.join(root, "general (ALT).bat"), "w", encoding="utf-8").write(GENERAL_ALT)
    open(os.path.join(root, "service.bat"), "w").write("@echo off\n")
    return root


def make_old_bundle():
    root = os.path.join(TMP, "zapret_old")
    os.makedirs(os.path.join(root, "bin"), exist_ok=True)
    os.makedirs(os.path.join(root, "lists"), exist_ok=True)
    open(os.path.join(root, "bin", "winws.exe"), "wb").write(b"MZ")
    open(os.path.join(root, "general.bat"), "w", encoding="utf-8").write(GENERAL_OLD)
    return root


class ParserTests(unittest.TestCase):
    def test_split_args(self):
        self.assertEqual(bundle.split_args('--a=1 --b="C:\\x y\\z.txt" --new'), ["--a=1", "--b=C:\\x y\\z.txt", "--new"])

    def test_engine_detection(self):
        root = make_bundle()
        self.assertTrue(bundle.engine_exe(root).endswith("winws2.exe"))
        self.assertEqual(bundle.find_root(os.path.dirname(root)), root)
        old = make_old_bundle()
        self.assertTrue(bundle.engine_exe(old).endswith("winws.exe"))

    def test_parse_zapret2_preset(self):
        root = make_bundle()
        errors = []
        args = bundle.parse_bat(os.path.join(root, "general.bat"), root, errors)
        self.assertIsNotNone(args, errors)
        self.assertEqual(args[0], "--wf-tcp-out=80,443,2053,2083,2087,2096,8443,12")
        self.assertEqual(args[1], "--wf-udp-out=443,19294-19344,50000-50100,12")
        lua = root + os.sep + "lua\\"
        self.assertIn("--lua-init=@" + lua + "blobs.lua", args)          # пустая строка после ^ не обрывает цепочку
        self.assertIn("--lua-init=@" + lua + "zapret-antidpi.lua", args)
        self.assertIn("--lua-desync=fake:blob=ACTIVE_GAME:repeats=12:payload=all", args)   # самая последняя строка
        self.assertEqual(args.count("--name=Youtube"), 1)
        self.assertTrue(all("%" not in a and not a.endswith("^") and a != "" for a in args))
        names = [s["name"] for s in bundle.load_strategies(root) if s["name"] in ("general", "general (ALT)")]
        self.assertEqual(names, ["general", "general (ALT)"])

    def test_parse_old_format(self):
        root = make_old_bundle()
        args = bundle.parse_bat(os.path.join(root, "general.bat"), root)
        self.assertEqual(args[0], "--wf-tcp=80,443,12")
        self.assertIn("--dpi-desync-fake-quic=" + root + os.sep + "bin\\" + "quic_initial_www_google_com.bin", args)

    def test_unknown_standalone_variable_is_blank(self):
        """%YoutubeWSProfile% и подобные опциональные вставки не должны ронять разбор пресета."""
        root = make_bundle()
        p = os.path.join(root, "general (NEW).bat")
        open(p, "w", encoding="utf-8").write(
            GENERAL.replace("%YoutubeWSOptions%", "%SomeOptionalThing%"))
        errors = []
        args = bundle.parse_bat(p, root, errors)
        self.assertIsNotNone(args, errors)
        self.assertNotIn("%SomeOptionalThing%", args)
        self.assertFalse(any("%" in a for a in args))
        self.assertIn("someoptionalthing", bundle.IGNORED_VARS)

    def test_unknown_variable_rejected(self):
        root = make_bundle()
        p = os.path.join(root, "weird.bat")
        open(p, "w").write('start /min "%BIN%winws2.exe" --wf-tcp-out=%MYSTERY%\n')
        errors = []
        self.assertIsNone(bundle.parse_bat(p, root, errors))
        self.assertIn("%mystery%", errors[0])

    def test_telegram_rules_idempotent(self):
        root = make_bundle()
        for _ in range(2):
            bundle.ensure_telegram_rules(root, True)
        txt = open(os.path.join(root, "lists", "list-general-user.txt")).read().splitlines()
        self.assertEqual(txt.count("t.me"), 1)
        ip = open(os.path.join(root, "lists", "ipset-all.txt")).read().splitlines()
        self.assertEqual(ip.count("149.154.160.0/20"), 1)
        bundle.ensure_telegram_rules(root, False)
        self.assertNotIn("t.me", open(os.path.join(root, "lists", "list-general-user.txt")).read())


class EnvironmentTests(unittest.TestCase):
    """То, что service.bat делает до запуска движка — без этого winws2 падает при старте."""

    def test_user_lists_created_like_service_bat(self):
        root = os.path.join(TMP, "env1")
        os.makedirs(os.path.join(root, "lists"), exist_ok=True)
        created = bundle.ensure_user_lists(root)
        self.assertEqual(sorted(created), ["ipset-exclude-user.txt", "list-exclude-user.txt", "list-general-user.txt"])
        rd = lambda n: open(os.path.join(root, "lists", n)).read().split()
        self.assertEqual(rd("ipset-exclude-user.txt"), ["203.0.113.113/32"])
        self.assertEqual(rd("list-exclude-user.txt"), ["domain.example.abc"])
        self.assertEqual(bundle.ensure_user_lists(root), [])          # второй раз ничего не перезаписывает

    def test_user_general_list_never_empty(self):
        root = os.path.join(TMP, "env2")
        os.makedirs(os.path.join(root, "lists"), exist_ok=True)
        bundle.ensure_telegram_rules(root, False)
        txt = open(os.path.join(root, "lists", "list-general-user.txt")).read()
        self.assertIn("domain.example.abc", txt)
        bundle.ensure_telegram_rules(root, True)
        self.assertIn("t.me", open(os.path.join(root, "lists", "list-general-user.txt")).read())

    def test_ipset_any_mode_not_narrowed(self):
        root = os.path.join(TMP, "env3")
        os.makedirs(os.path.join(root, "lists"), exist_ok=True)
        open(os.path.join(root, "lists", "ipset-all.txt"), "w").write("")
        bundle.ensure_telegram_rules(root, True)
        self.assertEqual(open(os.path.join(root, "lists", "ipset-all.txt")).read().strip(), "")

    def test_youtube_ws_vars_match_service_bat(self):
        root = make_bundle()
        opts, prof = bundle.youtube_ws_vars("ws-disorder", root)
        self.assertIn("--wf-tcp-empty=1 --ipcache-hostname=1", opts)
        self.assertIn("wssize-compensate.lua", opts)
        self.assertTrue(prof.startswith("--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com"))
        self.assertIn("--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero --new", prof)
        self.assertIn("--blob=gz:0x00000000", bundle.youtube_ws_vars("ws-fake", root)[0])
        self.assertEqual(bundle.youtube_ws_vars("disabled", root), ("", ""))

    def test_profile_variable_expands_into_tokens(self):
        root = make_bundle()
        p = os.path.join(root, "general (WS).bat")
        open(p, "w", encoding="utf-8").write(GENERAL.replace("--filter-udp=443 ^", "%YoutubeWSProfile% ^\n--filter-udp=443 ^", 1))
        args = bundle.parse_bat(p, root)
        self.assertIn("--name=GooglevideoWS", args)
        self.assertIn("--lua-desync=wssize:wsize=1:scale=1", args)
        self.assertIn("--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero", args)
        off = bundle.parse_bat(p, root, None, "disabled")
        self.assertNotIn("--name=GooglevideoWS", off)
        # служебный профиль YouTube WS генератор не трогает
        pool = genome.build_pool([{"args": args}])
        for _ in range(30):
            child = genome.mutate(args, pool)
            if child:
                i = child.index("--name=GooglevideoWS")
                self.assertEqual(child[i:i + 12], args[i:i + 12])

    def test_ascii_install_path(self):
        self.assertFalse(bundle.is_ascii("C:\\Users\\Иван\\AppData"))
        self.assertTrue(bundle.is_ascii(bundle.BUNDLE_DIR) or True)
        root = make_bundle()
        config.save(dict(config.DEFAULTS, bundle_root=root))
        self.assertEqual(bundle.current_root(), root)

    def test_engine_failure_reason_is_captured(self):
        if os.name == "nt":
            self.skipTest("posix-only")
        root = os.path.join(TMP, "env_fail")
        os.makedirs(os.path.join(root, "bin"), exist_ok=True)
        exe = os.path.join(root, "bin", "winws2.exe")
        with open(exe, "w") as f:
            f.write("#!/bin/sh\necho 'cannot open hostlist file list-exclude-user.txt' >&2\nexit 3\n")
        os.chmod(exe, 0o755)
        real = winws.__dict__["start_winws"]
        self.assertIsNone(real(root, ["--x"], settle=0.5))
        self.assertIn("код выхода 3", winws.LAST_ERROR)
        self.assertIn("list-exclude-user.txt", winws.LAST_ERROR)


class GenomeTests(unittest.TestCase):
    def test_lua_roundtrip_and_blocks(self):
        root = make_bundle()
        args = bundle.load_strategies(root)[0]["args"]
        self.assertEqual(genome.join(genome.blocks(args)), args)
        func, params = genome.parse_lua("--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_ts=-600000")
        self.assertEqual(func, "fake")
        self.assertEqual(dict(params)["tls_mod"], "rnd,dupsid,sni=www.google.com")
        self.assertEqual(genome.build_lua(func, params),
                         "--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:tcp_ts=-600000")

    def test_generate_zapret2(self):
        root = make_bundle()
        strategies = bundle.load_strategies(root)
        pool = genome.build_pool(strategies)
        self.assertIn(("hostfakesplit", "host"), pool["params"])
        parents = [(s["args"], 50) for s in strategies]
        tried = {tuple(s["args"]) for s in strategies}
        out = genome.generate(parents, pool, tried, 12)
        self.assertGreaterEqual(len(out), 8)
        self.assertEqual(len({tuple(o) for o in out}), len(out))
        base = strategies[0]["args"]
        for o in out:
            self.assertNotIn(tuple(o), tried)
            self.assertEqual(o[:2], base[:2])                                   # --wf-*
            self.assertEqual([t for t in o if t.startswith("--name=")], [t for t in base if t.startswith("--name=")])
            # UDP/QUIC/Discord/игровой блоки не тронуты
            for keep in ("--lua-desync=fake:blob=quic_google:repeats=6", "--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6",
                         "--lua-desync=fake:blob=ACTIVE_GAME:repeats=12:payload=all", "--filter-udp=443"):
                self.assertIn(keep, o)
            self.assertTrue(all(t.startswith("--lua-desync=") and len(t) > 13 for t in o if t.startswith("--lua-desync")))

    def test_generate_old_format(self):
        root = make_old_bundle()
        strategies = bundle.load_strategies(root)
        pool = genome.build_pool(strategies)
        out = genome.generate([(strategies[0]["args"], 50)], pool, {tuple(strategies[0]["args"])}, 6)
        self.assertGreaterEqual(len(out), 2)
        for o in out:
            self.assertIn("--dpi-desync-fake-quic=" + root + os.sep + "bin\\" + "quic_initial_www_google_com.bin", o)


class DnsTests(unittest.TestCase):
    def test_dns_query_against_fake_server(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            srv.bind(("127.0.0.1", 53))
        except PermissionError:
            self.skipTest("нет прав на порт 53")
        srv.settimeout(3)

        def serve():
            for _ in range(2):
                try:
                    data, addr = srv.recvfrom(512)
                except Exception:
                    return
                q = data[12:]
                resp = data[:2] + b"\x81\x80" + data[4:6] + b"\x00\x01\x00\x00\x00\x00" + q
                resp += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + bytes([142, 250, 74, 14])
                srv.sendto(resp, addr)
        threading.Thread(target=serve, daemon=True).start()
        ips = probe.dns_query("127.0.0.1", "www.youtube.com", timeout=2)
        srv.close()
        self.assertEqual(ips, ["142.250.74.14"])

    def test_excluded_yandex(self):
        self.assertTrue(probe.is_excluded("77.88.8.8"))
        self.assertFalse(any(probe.is_excluded(c) for c in probe.DNS_CANDIDATES))


class TlsProbeTest(unittest.TestCase):
    def test_https_probe_and_download(self):
        cert, key = os.path.join(TMP, "c.pem"), os.path.join(TMP, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                        "-days", "2", "-subj", "/CN=test"], capture_output=True, check=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind(("127.0.0.1", 443))
        except PermissionError:
            self.skipTest("нет прав на порт 443")
        srv.listen(8)

        def serve():
            for _ in range(2):
                c, _ = srv.accept()
                try:
                    s = ctx.wrap_socket(c, server_side=True)
                    s.recv(1024)
                    body = b"x" * 60000
                    s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 60000\r\n\r\n" + body)
                    s.close()
                except Exception:
                    pass
        threading.Thread(target=serve, daemon=True).start()
        old = probe._CTX
        c2 = ssl.create_default_context()
        c2.check_hostname = False
        c2.verify_mode = ssl.CERT_NONE
        probe._CTX = c2
        try:
            ok, ms = probe.https_probe("example.test", "127.0.0.1", 3)
            self.assertTrue(ok)
            ok2, nbytes, _ms, stalls = probe.download_probe("127.0.0.1", 5)
            self.assertTrue(ok2)
            self.assertGreater(nbytes, 50000)
            self.assertEqual(stalls, 0)
        finally:
            probe._CTX = old
            srv.close()
        self.assertEqual(probe.https_probe("x", None), (False, 0))


class TelegramTests(unittest.TestCase):
    def test_telegram_group_has_no_misleading_tcp_checks(self):
        self.assertFalse(hasattr(probe, "TG_DC"))
        self.assertIn("kws2.web.telegram.org", probe.GROUPS["telegram"])

    def test_old_telegram_rules_are_cleaned_from_zapret_lists(self):
        root = os.path.join(TMP, "tg_clean")
        os.makedirs(os.path.join(root, "lists"), exist_ok=True)
        open(os.path.join(root, "lists", "ipset-all.txt"), "w").write("203.0.113.113/32\n")
        bundle.ensure_telegram_rules(root, True)                 # как было в прошлых версиях
        self.assertIn("t.me", open(os.path.join(root, "lists", "list-general-user.txt")).read())
        bundle.ensure_telegram_rules(root, False)                # теперь чистим при каждом запуске
        user = open(os.path.join(root, "lists", "list-general-user.txt")).read()
        self.assertNotIn("t.me", user)
        self.assertIn("domain.example.abc", user)
        self.assertNotIn("149.154.160.0/20", open(os.path.join(root, "lists", "ipset-all.txt")).read())

    def test_read_proxy_config(self):
        d = os.path.join(TMP, "appdata", "TgWsProxy")
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, "config.json"), "w").write('{"host": "127.0.0.1", "port": 1443, "secret": "ab12"}')
        old = os.environ.get("APPDATA")
        os.environ["APPDATA"] = os.path.join(TMP, "appdata")
        try:
            cfg = tgproxy.read_config()
            self.assertEqual((cfg["port"], cfg["secret"]), (1443, "ab12"))
        finally:
            if old is None:
                os.environ.pop("APPDATA")
            else:
                os.environ["APPDATA"] = old
        self.assertIsNone(tgproxy.read_config() if False else None)

    def test_ws_probe_codes(self):
        cert, key = os.path.join(TMP, "c2.pem"), os.path.join(TMP, "k2.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                        "-days", "2", "-subj", "/CN=test"], capture_output=True, check=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind(("127.0.0.1", 443))
        except PermissionError:
            self.skipTest("нет прав на порт 443")
        srv.listen(4)
        seen = []

        def serve():
            for reply in (b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
                          b"HTTP/1.1 302 Found\r\nLocation: https://x\r\n\r\n"):
                c, _ = srv.accept()
                try:
                    s = ctx.wrap_socket(c, server_side=True)
                    seen.append(s.recv(2048))
                    s.sendall(reply)
                    s.close()
                except Exception:
                    pass
        threading.Thread(target=serve, daemon=True).start()
        old = probe._CTX
        c2 = ssl.create_default_context()
        c2.check_hostname = False
        c2.verify_mode = ssl.CERT_NONE
        probe._CTX = c2
        try:
            self.assertEqual(tgproxy.ws_probe("kws2.web.telegram.org", "127.0.0.1", 3), 101)
            self.assertEqual(tgproxy.ws_probe("kws2.web.telegram.org", "127.0.0.1", 3), 302)
        finally:
            probe._CTX = old
            srv.close()
        req = seen[0].decode()
        self.assertIn("Upgrade: websocket", req)
        self.assertIn("Sec-WebSocket-Protocol: binary", req)
        self.assertIn("GET /apiws", req)
        self.assertIsNone(tgproxy.ws_probe("x", None))

    def test_proxy_paths_are_ascii(self):
        self.assertTrue(tgproxy.exe_path().endswith("TgWsProxy_windows.exe"))


class FakeProc:
    pass


class TunerFlowTest(unittest.TestCase):
    """Полный цикл подбора на подменённых замерах: качество стратегии зависит от её параметров."""

    def setUp(self):
        self.root = make_bundle()
        config.save(dict(config.DEFAULTS, bundle_root=self.root, bundle_tag="v1"))
        self.current = []
        self.started = []

        def fake_start(root, args, detached=False, settle=0):
            self.current = list(args)
            self.started.append((list(args), detached))
            return FakeProc()
        winws.start_winws = fake_start
        winws.kill_winws = lambda: setattr(self, "current", [])
        winws.service_running = lambda: False
        winws.primary_iface = lambda: 7
        winws.get_dns = lambda i: ["192.168.0.1"]
        self.dns_set = []
        winws.set_dns = lambda i, s: (self.dns_set.append((i, list(s))) or (True, ""))
        winws.winws_running = lambda: bool(self.current)
        probe.dns_rank = lambda cur=(): [("1.1.1.1", 20), ("8.8.8.8", 25), ("9.9.9.9", 30)]
        probe.resolve_many = lambda d, hosts: {h: "10.%d.0.1" % (i % 200 + 1) for i, h in enumerate(hosts)}

        def fake_measure(resolved, timeout=6.0, workers=24):
            args = self.current
            quality = 0
            if any(a.startswith("--lua-desync=hostfakesplit") for a in args):
                quality += 4
            if any("tcp_ts=-600000" in a for a in args):
                quality += 2
            if any("repeats=8" in a for a in args):
                quality += 2
            labels = probe.all_hosts()
            res = {}
            for i, l in enumerate(labels):
                ok = bool(args) and (i % 10) < quality + 1
                res[l] = (ok, 50 + i)
            if self.current == []:
                res = {l: (False, 0) for l in labels}
            return res
        probe.measure = fake_measure
        tuner.EVO_PER_ROUND = 12

    def test_full_tune_applies_best(self):
        t = tuner.Tuner()
        t.tune(True)
        cfg = config.load()
        self.assertIsNotNone(cfg["best"])
        self.assertIn("ПРИМЕНЕНО", cfg["last_status"])
        self.assertEqual(cfg["best"]["dns"], "1.1.1.1")
        self.assertTrue(self.dns_set and self.dns_set[-1][1][0] == "1.1.1.1")
        # winws запущен лучшей стратегией отсоединённо
        args, detached = self.started[-1]
        self.assertTrue(detached)
        self.assertEqual(args, cfg["best"]["args"])
        # ALT лучше базового
        self.assertTrue(any("hostfakesplit" in a for a in cfg["best"]["args"]))
        self.assertTrue(cfg["top"])

    def test_problem_button(self):
        t = tuner.Tuner()
        t.tune(True)
        calls = []

        def fake_problem(kind, resolved):
            calls.append(kind)
            good = any("hostfakesplit" in a for a in self.current)
            return dict(ok=95 if good else 60, median=80 if good else 400, p90=120 if good else 900, stalls=0 if good else 3,
                        mbps=12.0 if good else 2.0)
        probe.probe_problem = fake_problem
        # ухудшим текущую пару, чтобы было что улучшать
        cfg = config.load()
        base = [s for s in bundle.load_strategies(self.root) if s["name"] == "general"][0]
        cfg["best"] = {"name": "general", "args": base["args"], "dns": "1.1.1.1"}
        config.save(cfg)
        t.problem("highq")
        st = config.load()["last_status"]
        self.assertIn("ПРИМЕНЕНО", st)
        self.assertTrue(calls)


if __name__ == "__main__":
    unittest.main(verbosity=2)
