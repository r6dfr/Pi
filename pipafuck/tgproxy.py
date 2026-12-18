"""Telegram: официальный локальный прокси Flowseal/tg-ws-proxy (MIT).

zapret Telegram не лечит: его замедляют на уровне IP серверов, а не DPI. tg-ws-proxy проводит трафик Telegram Desktop
через обычное HTTPS/WebSocket-соединение к доменам kws*.web.telegram.org, которые доступны.
"""
import base64
import json
import os
import socket
import subprocess
import time
import urllib.request

from . import bundle, probe, winws

EXE_NAME = "TgWsProxy_windows.exe"
URL = "https://github.com/Flowseal/tg-ws-proxy/releases/latest/download/" + EXE_NAME
KWS_HOSTS = ["kws1.web.telegram.org", "kws2.web.telegram.org", "kws3.web.telegram.org",
             "kws4.web.telegram.org", "kws5.web.telegram.org"]


def exe_dir():
    return os.path.join(os.path.dirname(bundle.BUNDLE_DIR), "tg")


def exe_path():
    return os.path.join(exe_dir(), EXE_NAME)


def installed():
    return os.path.isfile(exe_path())


def download(progress=lambda done, total: None):
    os.makedirs(exe_dir(), exist_ok=True)
    tmp = exe_path() + ".part"
    req = urllib.request.Request(URL, headers={"User-Agent": bundle.UA})
    with urllib.request.urlopen(req, timeout=60) as r, open(tmp, "wb") as f:
        total = int(r.headers.get("Content-Length") or 0)
        done = 0
        while True:
            chunk = r.read(65536)
            if not chunk:
                break
            f.write(chunk)
            done += len(chunk)
            progress(done, total)
    if os.path.getsize(tmp) < 100_000:
        os.remove(tmp)
        raise RuntimeError("скачанный файл слишком мал — вероятно, загрузка заблокирована или файл переименован")
    os.replace(tmp, exe_path())


def running():
    if not winws.IS_WIN:
        return False
    _rc, out = winws.run(["tasklist", "/NH"])
    return EXE_NAME.lower() in out.lower()


def stop():
    if winws.IS_WIN:
        winws.run(["taskkill", "/F", "/IM", EXE_NAME, "/T"])


def start():
    flags = (winws.DETACHED_PROCESS | winws.CREATE_NO_WINDOW) if winws.IS_WIN else 0
    subprocess.Popen([exe_path()], cwd=exe_dir(), creationflags=flags,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def config_path():
    base = os.environ.get("APPDATA") or os.path.expanduser("~/.config")
    return os.path.join(base, "TgWsProxy", "config.json")


def read_config(wait=0.0):
    """Настройки, которые прокси создаёт при первом запуске (host/port/secret)."""
    deadline = time.time() + wait
    while True:
        try:
            with open(config_path(), "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            if time.time() >= deadline:
                return None
            time.sleep(0.5)


# ---------------------------------------------------------------- диагностика WebSocket-доступа

def ws_probe(host, ip, timeout=6.0, path="/apiws"):
    """HTTP-код ответа на WebSocket-upgrade (101 — работает, 302 — WS недоступен), либо None при сбое."""
    if not ip:
        return None
    try:
        raw = socket.create_connection((ip, 443), timeout=timeout)
        try:
            raw.settimeout(timeout)
            s = probe._CTX.wrap_socket(raw, server_hostname=host)
            try:
                key = base64.b64encode(os.urandom(16)).decode()
                s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                           "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n"
                           "Origin: https://web.telegram.org\r\nUser-Agent: Mozilla/5.0\r\n\r\n" % (path, host, key)).encode())
                head = s.recv(64)
            finally:
                s.close()
        finally:
            raw.close()
        if head.startswith(b"HTTP/") and len(head) >= 12:
            return int(head[9:12])
    except Exception:  # noqa: BLE001
        pass
    return None


def check_ws(resolver_server=None):
    """{хост: код} для kws1..kws5."""
    res = probe.resolve_many(resolver_server, KWS_HOSTS)
    out = {}
    for h in KWS_HOSTS:
        out[h] = ws_probe(h, res.get(h))
    return out
