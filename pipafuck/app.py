"""Окно приложения (tkinter): тёмная тема, крупный логотип, закруглённые кнопки, полоса прогресса."""
import os
import sys
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import APP_NAME, APP_VERSION, bundle, config, winws
from .tuner import Tuner

BG, PANEL, TEXT, MUTED = "#0B0614", "#150B2B", "#E9DDFF", "#B9A8DD"
STYLES = {
    "normal": ("#3A1C7A", "#6D2BD9"),
    "on": ("#C2189A", "#E5239F"),      # «Включить обход (натянуть)»
    "off": ("#9B1B28", "#D03340"),     # «Выключить обход»
    "danger": ("#9B1B28", "#D03340"),
    "accent": ("#5B2BB8", "#8A4BFF"),
}


def resource_path(rel):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(base, rel)


class RoundButton(tk.Canvas):
    def __init__(self, master, text, command, style="normal", width=300, height=46, font=("Segoe UI", 11, "bold")):
        super().__init__(master, width=width, height=height, bg=BG, highlightthickness=0, takefocus=1)
        self.command, self.w, self.h, self.font = command, width, height, font
        self.text, self.style, self.hover, self.enabled = text, style, False, True
        self.bind("<Enter>", lambda e: self._set_hover(True))
        self.bind("<Leave>", lambda e: self._set_hover(False))
        self.bind("<Button-1>", lambda e: self._click())
        self.bind("<Return>", lambda e: self._click())
        self.bind("<space>", lambda e: self._click())
        self.bind("<FocusIn>", lambda e: self._draw())
        self.bind("<FocusOut>", lambda e: self._draw())
        self._draw()

    def _set_hover(self, v):
        self.hover = v
        self._draw()

    def _click(self):
        if self.enabled and self.command:
            self.command()

    def configure_button(self, text=None, style=None, enabled=None):
        if text is not None:
            self.text = text
        if style is not None:
            self.style = style
        if enabled is not None:
            self.enabled = enabled
        self._draw()

    def _draw(self):
        self.delete("all")
        base, hi = STYLES[self.style]
        focused = self.focus_get() is self
        fill = hi if (self.hover or focused) and self.enabled else base
        if not self.enabled:
            fill = "#2A2340"
        r, pad = 16, 3
        x1, y1, x2, y2 = pad, pad, self.w - pad, self.h - pad
        pts = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2, x2 - r, y2, x1 + r, y2,
               x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
        self.create_polygon(pts, smooth=True, fill=fill, outline="#FFFFFF" if focused else "", width=3 if focused else 0)
        self.create_text(self.w // 2, self.h // 2, text=self.text, fill="#FFFFFF" if self.enabled else "#7C7396", font=self.font)


class App:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("%s v%s" % (APP_NAME, APP_VERSION))
        self.root.configure(bg=BG)
        self.root.geometry("1040x800")
        self.root.minsize(960, 700)
        try:
            self.root.iconbitmap(resource_path(os.path.join("assets", "app.ico")))
        except Exception:  # noqa: BLE001
            pass
        self.tuner = Tuner()
        self.running_cache, self.running_ts = False, 0.0
        self._build()
        self._poll()

    # ---------------------------------------------------------------- UI
    def _build(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("Pipa.Horizontal.TProgressbar", troughcolor="#2B1659", background="#B14BFF",
                        bordercolor=BG, lightcolor="#B14BFF", darkcolor="#B14BFF", thickness=14)

        left = tk.Frame(self.root, bg=BG)
        left.pack(side="left", fill="y", padx=(24, 12), pady=18)
        try:
            self.logo = tk.PhotoImage(file=resource_path(os.path.join("assets", "logo.png")))
            tk.Label(left, image=self.logo, bg=BG).pack()
        except Exception:  # noqa: BLE001
            pass
        tk.Label(left, text="%s v%s" % (APP_NAME, APP_VERSION), bg=BG, fg="white", font=("Segoe UI", 18, "bold")).pack(pady=(6, 8))
        self.info = tk.Label(left, text="", bg=BG, fg=MUTED, justify="left", anchor="nw", wraplength=300, font=("Segoe UI", 10))
        self.info.pack(fill="x")
        self.prog_label = tk.Label(left, text="", bg=BG, fg=TEXT, wraplength=300, justify="left", font=("Segoe UI", 10))
        self.bar = ttk.Progressbar(left, style="Pipa.Horizontal.TProgressbar", length=300, mode="determinate", maximum=100)

        right = tk.Frame(self.root, bg=BG)
        right.pack(side="left", fill="both", expand=True, padx=(12, 24), pady=18)
        grid = tk.Frame(right, bg=BG)
        grid.pack(anchor="n")

        def btn(r, c, text, cmd, style="normal", span=1, w=300):
            b = RoundButton(grid, text, cmd, style, width=w * span + (10 if span > 1 else 0))
            b.grid(row=r, column=c, columnspan=span, padx=5, pady=5)
            return b

        self.b_toggle = btn(0, 0, "Включить обход (натянуть)", self.toggle, "on", span=2, w=300)
        self.b_quick = btn(1, 0, "Подобрать (быстро)", lambda: self.job(self.tuner.tune, False))
        self.b_full = btn(1, 1, "Полный перебор", lambda: self.job(self.tuner.tune, True))
        self.b_stop = btn(2, 0, "Остановить подбор", self.tuner.cancel, "danger", span=2)
        tk.Label(grid, text="Если после подбора есть проблемы с YouTube:", bg=BG, fg=MUTED,
                 font=("Segoe UI", 10)).grid(row=3, column=0, columnspan=2, sticky="w", padx=8, pady=(10, 0))
        btn(4, 0, "Грузится вечно", lambda: self.job(self.tuner.problem, "forever"))
        btn(4, 1, "Идёт рывками", lambda: self.job(self.tuner.problem, "stutter"))
        btn(5, 0, "Тормозит в высоком качестве", lambda: self.job(self.tuner.problem, "highq"), span=2)
        btn(6, 0, "Подобрать DNS (без Яндекса)", lambda: self.job(self.tuner.tune_dns))
        btn(6, 1, "Вернуть DNS как было", self.tuner.restore_dns)
        btn(7, 0, "Обновить пакет стратегий", lambda: self.job(self._update_bundle))
        btn(7, 1, "Указать архив вручную", self.pick_zip)
        btn(8, 0, "Исключение для Защитника Windows", self.defender_exclusion, span=2)

        self.tg_var = tk.BooleanVar(value=config.load().get("telegram_rules", True))
        self.auto_var = tk.BooleanVar(value=False)
        opts = tk.Frame(right, bg=BG)
        opts.pack(anchor="w", padx=8, pady=(8, 0))
        for text, var, cmd in (("Правила для Telegram (домены и IP-диапазоны)", self.tg_var, self.on_tg),
                               ("Запускать обход при входе в Windows", self.auto_var, self.on_auto)):
            tk.Checkbutton(opts, text=text, variable=var, command=cmd, bg=BG, fg=TEXT, selectcolor=PANEL, activebackground=BG,
                           activeforeground=TEXT, font=("Segoe UI", 10)).pack(anchor="w")

        self.admin_label = tk.Label(right, text="", bg=BG, fg="#FF6B6B", font=("Segoe UI", 10, "bold"))
        self.admin_label.pack(anchor="w", padx=8, pady=(6, 0))
        self.log = tk.Text(right, height=11, bg=PANEL, fg=TEXT, relief="flat", font=("Consolas", 9), wrap="word")
        self.log.pack(fill="both", expand=True, padx=8, pady=(10, 0))
        self.log.configure(state="disabled")
        self._log_len = 0
        if not winws.is_admin():
            self.admin_label.configure(text="⚠ Запустите программу от имени администратора — без этого обход не работает.")

    # ---------------------------------------------------------------- действия
    def job(self, fn, *args):
        if not self.tuner.run_job(fn, *args):
            messagebox.showinfo(APP_NAME, "Подбор уже идёт.")

    def _update_bundle(self):
        self.tuner.set_progress("Скачиваю пакет zapret…")
        self.tuner.log("Проверяю последнюю версию пакета zapret (Flowseal)…")
        was = winws.winws_running()
        old = config.load().get("bundle_tag")
        root, tag = bundle.download_latest(lambda d, t: self.tuner.set_progress("Скачиваю пакет zapret…", d, t))
        bundle.ensure_telegram_rules(root, config.load().get("telegram_rules", True))
        cfg = config.load()
        if cfg.get("best"):  # пути к файлам в аргументах привязаны к папке версии — подбор нужно повторить
            self.tuner.log("Пакет обновлён (%s → %s). Запустите подбор заново: старая стратегия ссылается на прежнюю папку." % (old, tag))
            config.update(best=None, top=[])
        else:
            self.tuner.log("Установлен пакет %s" % tag)
        if was:
            winws.kill_winws()

    def pick_zip(self):
        path = filedialog.askopenfilename(title="Архив zapret-discord-youtube (zip)", filetypes=[("ZIP", "*.zip")])
        if not path:
            return

        def work():
            root = bundle.install_zip(path, "manual")
            bundle.ensure_telegram_rules(root, config.load().get("telegram_rules", True))
            config.update(best=None, top=[])
            self.tuner.log("Пакет установлен из файла. Запустите подбор.")
        self.job(work)

    def defender_exclusion(self):
        folder = os.path.dirname(bundle.BUNDLE_DIR)
        if not messagebox.askyesno(
                APP_NAME,
                "Защитник Windows часто удаляет драйвер WinDivert (WinDivert64.sys) как «потенциально нежелательный», "
                "после чего обход не запускается.\n\nДобавить папку\n%s\nв исключения Защитника?" % folder):
            return
        os.makedirs(folder, exist_ok=True)
        ok, out = winws.add_defender_exclusion(folder)
        self.tuner.log("Исключение добавлено: %s. Нажмите «Обновить пакет стратегий», чтобы файлы скачались заново." % folder
                       if ok else "Не удалось добавить исключение: %s" % out.strip()[:200])

    def toggle(self):
        if self.tuner.busy:
            return
        if winws.winws_running():
            self.tuner.stop()
            self.tuner.log("Обход выключен")
        elif config.load().get("best"):
            ok = self.tuner.start_best()
            if ok:
                self.tuner.log("Обход включён")
        else:
            messagebox.showinfo(APP_NAME, "Сначала нажмите «Подобрать (быстро)» или «Полный перебор».")

    def on_tg(self):
        config.update(telegram_rules=bool(self.tg_var.get()))
        root = bundle.current_root()
        if root:
            bundle.ensure_telegram_rules(root, bool(self.tg_var.get()))
            self.tuner.log("Правила для Telegram %s. Перезапустите обход, чтобы они вступили в силу." %
                           ("включены" if self.tg_var.get() else "выключены"))

    def on_auto(self):
        ok, out = (winws.autostart_enable() if self.auto_var.get() else winws.autostart_disable())
        self.tuner.log("Автозапуск %s" % ("настроен" if ok else "не удалось изменить: %s" % out.strip()[:150]))
        config.update(autostart=bool(self.auto_var.get()))

    # ---------------------------------------------------------------- обновление экрана
    def _poll(self):
        t = self.tuner
        now = time.time()
        if now - self.running_ts > 3:
            self.running_cache, self.running_ts = (winws.winws_running() if not t.busy else self.running_cache), now
        cfg = config.load()
        best = cfg.get("best")
        lines = ["● Обход ВКЛЮЧЁН" if self.running_cache else "○ Обход выключен"]
        if t.busy:
            lines.append("⏳ Идёт подбор (обход на это время отключается)")
        if best:
            lines.append("Стратегия: %s" % best["name"])
            lines.append("DNS: %s" % (best.get("dns") or "системный"))
        lines.append("Пакет zapret: %s" % (cfg.get("bundle_tag") or "не скачан (скачается при первом подборе)"))
        lines.append("Последний подбор: %s" % (cfg.get("last_status") or "ещё не было"))
        if cfg.get("last_matrix"):
            lines.append("Лучшие варианты:\n%s" % cfg["last_matrix"])
        self.info.configure(text="\n".join(lines))

        if t.busy:
            self.prog_label.configure(text=t.progress)
            self.prog_label.pack(fill="x", pady=(10, 2))
            self.bar.pack(pady=(0, 4))
            if t.total > 0:
                self.bar.configure(mode="determinate")
                self.bar.stop()
                self.bar["value"] = t.done * 100 / t.total
            else:
                if str(self.bar.cget("mode")) != "indeterminate":
                    self.bar.configure(mode="indeterminate")
                    self.bar.start(15)
        else:
            self.prog_label.pack_forget()
            self.bar.stop()
            self.bar.pack_forget()

        self.b_toggle.configure_button("Выключить обход" if self.running_cache else "Включить обход (натянуть)",
                                       "off" if self.running_cache else "on", enabled=not t.busy)
        self.b_stop.configure_button(enabled=t.busy)

        with t._lock:
            fresh = t.log_seq - self._log_len
            new = t.log_lines[-fresh:] if fresh > 0 else []
            self._log_len = t.log_seq
        if new:
            self.log.configure(state="normal")
            for line in new:
                self.log.insert("end", line + "\n")
            self.log.see("end")
            self.log.configure(state="disabled")
        self.root.after(500, self._poll)

    def run(self):
        self.root.mainloop()


def autostart_run():
    """Запуск из планировщика: поднять лучший обход и выйти."""
    t = Tuner()
    t.start_best()


def main():
    if "--autostart" in sys.argv:
        autostart_run()
        return
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:  # noqa: BLE001
        pass
    App().run()
