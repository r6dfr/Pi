"""Управление процессом winws.exe, службой zapret, DNS Windows и автозапуском."""
import json
import os
import subprocess
import sys
import time

CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008
IS_WIN = os.name == "nt"


def _flags():
    return CREATE_NO_WINDOW if IS_WIN else 0


def run(cmd, timeout=30):
    """(код, вывод). Никогда не бросает исключений."""
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=_flags(), stdin=subprocess.DEVNULL)
        out = (p.stdout or b"") + (p.stderr or b"")
        for enc in ("utf-8", "cp866", "cp1251"):
            try:
                return p.returncode, out.decode(enc)
            except UnicodeDecodeError:
                continue
        return p.returncode, out.decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001
        return -1, str(e)


def is_admin():
    if not IS_WIN:
        return True
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


# ---------------------------------------------------------------- winws.exe

ENGINE_NAMES = ("winws2.exe", "winws.exe")


def engine_exe(root):
    for name in ENGINE_NAMES:
        p = os.path.join(root, "bin", name)
        if os.path.isfile(p):
            return p
    return None


def winws_running():
    if not IS_WIN:
        return False
    _rc, out = run(["tasklist", "/NH"])
    low = out.lower()
    return any(name in low for name in ENGINE_NAMES)


def kill_winws():
    if IS_WIN:
        for name in ENGINE_NAMES:
            run(["taskkill", "/F", "/IM", name, "/T"])
        run(["sc", "stop", "WinDivert"])   # освобождаем драйвер перехвата, как это делает service.bat
        time.sleep(0.6)


LAST_ERROR = ""


def _engine_log_path():
    from . import config
    os.makedirs(config.APPDIR, exist_ok=True)
    return os.path.join(config.APPDIR, "engine.log")


def start_winws(root, args, detached=False, settle=2.2):
    """Запускает winws2.exe/winws.exe. Popen или None, если процесс сразу завершился —
    тогда текст ошибки движка в LAST_ERROR."""
    global LAST_ERROR
    LAST_ERROR = ""
    exe = engine_exe(root)
    if exe is None:
        LAST_ERROR = "в bin нет winws2.exe/winws.exe"
        return None
    flags = (DETACHED_PROCESS | CREATE_NO_WINDOW) if (detached and IS_WIN) else _flags()
    try:
        with open(_engine_log_path(), "wb") as logf:
            proc = subprocess.Popen([exe] + list(args), cwd=os.path.join(root, "bin"), creationflags=flags,
                                    stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT)
    except Exception as e:  # noqa: BLE001
        LAST_ERROR = "не удалось запустить процесс: %s" % e
        return None
    time.sleep(settle)
    if proc.poll() is not None:
        text = ""
        try:
            with open(_engine_log_path(), "rb") as f:
                raw = f.read(4000)
            for enc in ("utf-8", "cp866", "cp1251"):
                try:
                    text = raw.decode(enc)
                    break
                except UnicodeDecodeError:
                    continue
        except OSError:
            pass
        text = " | ".join(l.strip() for l in text.splitlines() if l.strip())[:700]
        LAST_ERROR = "код выхода %s%s" % (proc.returncode, (": " + text) if text else " (движок ничего не написал)")
        return None
    return proc


# ---------------------------------------------------------------- окружение (то, что делает service.bat)

def tcp_timestamps_enabled():
    _rc, out = run(["netsh", "interface", "tcp", "show", "global"])
    low = out.lower()
    return "timestamps" in low and any("timestamps" in l.lower() and "enabled" in l.lower() for l in out.splitlines())


def ensure_tcp_timestamps():
    """Стратегии с tcp_ts/fooling=ts требуют включённых TCP-timestamps. True, если пришлось включить."""
    if not IS_WIN or tcp_timestamps_enabled():
        return False
    run(["netsh", "interface", "tcp", "set", "global", "timestamps=enabled"])
    return True


def bfe_running():
    if not IS_WIN:
        return True
    _rc, out = run(["sc", "query", "BFE"])
    return "RUNNING" in out


def cleanup_windivert():
    """Если движок не запущен, а служба WinDivert висит — удаляем её (как делает диагностика service.bat)."""
    if not IS_WIN or winws_running():
        return False
    rc, _out = run(["sc", "query", "WinDivert"])
    if rc != 0:
        return False
    run(["net", "stop", "WinDivert"])
    run(["sc", "delete", "WinDivert"])
    run(["net", "stop", "WinDivert14"])
    run(["sc", "delete", "WinDivert14"])
    return True


def add_defender_exclusion(path):
    rc, out = _ps("Add-MpPreference -ExclusionPath '%s'" % path.replace("'", "''"))
    return rc == 0, out


# ---------------------------------------------------------------- служба zapret (если ставили service.bat)

def service_running(name="zapret"):
    if not IS_WIN:
        return False
    _rc, out = run(["sc", "query", name])
    return "RUNNING" in out


def stop_service(name="zapret"):
    run(["sc", "stop", name])
    time.sleep(1.0)


def start_service(name="zapret"):
    run(["sc", "start", name])


# ---------------------------------------------------------------- DNS

def _ps(script, timeout=30):
    return run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script], timeout)


def primary_iface():
    """Индекс интерфейса с маршрутом по умолчанию."""
    _rc, out = _ps("(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | "
                   "Select-Object -First 1).InterfaceIndex")
    try:
        return int(out.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        return None


def get_dns(iface):
    _rc, out = _ps("(Get-DnsClientServerAddress -InterfaceIndex %d -AddressFamily IPv4).ServerAddresses | "
                   "ConvertTo-Json -Compress" % iface)
    try:
        data = json.loads(out.strip() or "[]")
        return [data] if isinstance(data, str) else list(data)
    except Exception:  # noqa: BLE001
        return []


def set_dns(iface, servers):
    quoted = ",".join("'%s'" % s for s in servers)
    rc, out = _ps("Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses (%s)" % (iface, quoted))
    run(["ipconfig", "/flushdns"])
    return rc == 0, out


def reset_dns(iface):
    rc, out = _ps("Set-DnsClientServerAddress -InterfaceIndex %d -ResetServerAddresses" % iface)
    run(["ipconfig", "/flushdns"])
    return rc == 0, out


# ---------------------------------------------------------------- автозапуск (планировщик заданий)

TASK = "PipaFuckAuto"


def exe_path():
    return sys.executable if getattr(sys, "frozen", False) else os.path.abspath(sys.argv[0])


def autostart_enable():
    tr = '"%s" --autostart' % exe_path()
    rc, out = run(["schtasks", "/Create", "/F", "/TN", TASK, "/SC", "ONLOGON", "/RL", "HIGHEST", "/TR", tr])
    return rc == 0, out


def autostart_disable():
    rc, out = run(["schtasks", "/Delete", "/F", "/TN", TASK])
    return rc == 0, out


def autostart_enabled():
    rc, _out = run(["schtasks", "/Query", "/TN", TASK])
    return rc == 0
