"""Настройки приложения (JSON в %LOCALAPPDATA%\\PipaFuck)."""
import json
import os
import threading

APPDIR = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~/.local/share"), "PipaFuck")
CFG_PATH = os.path.join(APPDIR, "config.json")
_lock = threading.Lock()

DEFAULTS = {
    "bundle_root": "",       # папка, где лежит bin\winws.exe
    "bundle_tag": "",        # версия пакета Flowseal
    "best": None,            # {"name": ..., "args": [...], "dns": "1.1.1.1"}
    "top": [],               # лучшие стратегии прошлых подборов: [{"name", "args"}]
    "telegram_rules": False,  # устарело: правила Telegram в списках zapret больше не добавляются
    "prev_dns": None,        # {"iface": int, "servers": [...]} — чтобы вернуть как было
    "last_status": "",
    "last_matrix": "",
    "autostart": False,
}


def load():
    with _lock:
        try:
            with open(CFG_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            data = {}
    out = dict(DEFAULTS)
    out.update(data)
    return out


def save(cfg):
    with _lock:
        os.makedirs(APPDIR, exist_ok=True)
        tmp = CFG_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.replace(tmp, CFG_PATH)


def update(**kw):
    cfg = load()
    cfg.update(kw)
    save(cfg)
    return cfg
