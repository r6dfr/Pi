"""Пакет zapret (winws.exe + пресеты general*.bat) от Flowseal: загрузка, поиск, разбор пресетов, списки."""
import json
import os
import re
import shutil
import tempfile
import urllib.request
import zipfile

from . import config

API = "https://api.github.com/repos/Flowseal/zapret-discord-youtube/releases/latest"
UA = "PipaFuckPC/2.0"

# В новых пакетах Flowseal движок называется winws2.exe (zapret2), в старых — winws.exe
ENGINES = ("winws2.exe", "winws.exe")

# Диапазоны Telegram (официальный список сети Telegram)
TG_CIDRS = [
    "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.20.0/22",
    "91.108.56.0/22", "95.161.64.0/20", "149.154.160.0/20", "185.76.151.0/24",
]
TG_DOMAINS = [
    "telegram.org", "t.me", "telegram.me", "telegram.dog", "tx.me", "telesco.pe", "telegra.ph",
    "web.telegram.org", "api.telegram.org", "core.telegram.org", "cdn-telegram.org", "tg.dev",
    "td.telegram.org", "desktop.telegram.org", "updates.tdesktop.com",
]


BUNDLE_DIR = os.path.join(os.environ.get("ProgramData") or config.APPDIR, "PipaFuck", "zapret")


def is_ascii(path):
    try:
        path.encode("ascii")
        return True
    except UnicodeEncodeError:
        return False


def _open(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/vnd.github+json"})
    return urllib.request.urlopen(req, timeout=timeout)


def latest_release():
    """(tag, url_zip, size) последнего релиза."""
    with _open(API) as r:
        data = json.loads(r.read().decode("utf-8"))
    asset = next((a for a in data.get("assets", []) if a["name"].lower().endswith(".zip")), None)
    if asset is None:
        raise RuntimeError("В последнем релизе нет zip-архива")
    return data["tag_name"], asset["browser_download_url"], int(asset.get("size", 0))


def engine_exe(root):
    """Полный путь к winws2.exe (предпочтительно) или winws.exe в bin, либо None."""
    for name in ENGINES:
        p = os.path.join(root, "bin", name)
        if os.path.isfile(p):
            return p
    return None


def find_root(base):
    """Папка, в которой лежит bin\\winws2.exe (или winws.exe)."""
    for dirpath, _dirs, files in os.walk(base):
        low = {f.lower() for f in files}
        if os.path.basename(dirpath).lower() == "bin" and any(e in low for e in ENGINES):
            return os.path.dirname(dirpath)
    return None


def install_zip(zip_path, tag):
    dest = os.path.join(BUNDLE_DIR, re.sub(r"[^A-Za-z0-9.\-]", "_", tag) or "manual")
    if os.path.isdir(dest):
        shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest, exist_ok=True)
    with zipfile.ZipFile(zip_path) as z:
        z.extractall(dest)
    root = find_root(dest)
    if root is None:
        raise RuntimeError("В архиве не найден bin\\winws2.exe (или winws.exe)")
    # удаляем старые версии
    parent = os.path.dirname(dest)
    for name in os.listdir(parent):
        p = os.path.join(parent, name)
        if os.path.isdir(p) and os.path.abspath(p) != os.path.abspath(dest):
            shutil.rmtree(p, ignore_errors=True)
    config.update(bundle_root=root, bundle_tag=tag)
    return root


def download_latest(progress=lambda done, total: None):
    tag, url, size = latest_release()
    fd, tmp = tempfile.mkstemp(suffix=".zip")
    os.close(fd)
    try:
        with _open(url, timeout=60) as r, open(tmp, "wb") as f:
            total = size or int(r.headers.get("Content-Length") or 0)
            done = 0
            while True:
                chunk = r.read(65536)
                if not chunk:
                    break
                f.write(chunk)
                done += len(chunk)
                progress(done, total)
        return install_zip(tmp, tag), tag
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


def current_root():
    root = config.load().get("bundle_root") or ""
    if root and engine_exe(root) and is_ascii(root):   # кириллица в пути ломает загрузку lua-файлов
        return root
    return None


# ---------------------------------------------------------------- разбор пресетов general*.bat

def split_args(s):
    """Делит строку аргументов по пробелам с учётом кавычек (кавычки убираются)."""
    out, cur, quoted, has = [], [], False, False
    for ch in s:
        if ch == '"':
            quoted = not quoted
            has = True
            continue
        if ch.isspace() and not quoted:
            if has or cur:
                out.append("".join(cur))
                cur, has = [], False
            continue
        cur.append(ch)
        has = True
    if has or cur:
        out.append("".join(cur))
    return out


def _read_text(path):
    with open(path, "rb") as fh:
        raw = fh.read()
    for enc in ("utf-8-sig", "cp866", "cp1251"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


_ENGINE_RE = re.compile(r'winws2?\.exe"?\s*(--|\^\s*$)', re.I)
_SET_RE = re.compile(r'^\s*set\s+"?([A-Za-z_][\w]*)=(.*?)"?\s*$', re.I)


# Режимы «YouTube WS» из service.bat: профиль для googlevideo.com (ограничение размера окна), по умолчанию ws-disorder
WS_MODES = {
    "disabled": None,
    "ws-fake": ("--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5 "
                "--lua-desync=multidisorder:pos=1,midsld:ip_id=zero", "--blob=gz:0x00000000"),
    "ws-disorder": ("--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero", ""),
    "ws-disorder2": ("--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero", ""),
}
DEFAULT_WS = "ws-disorder"


def youtube_ws_vars(mode, root):
    """(YoutubeWSOptions, YoutubeWSProfile) — те же значения, что собирает service.bat (:youtube_ws_status)."""
    spec = WS_MODES.get(mode)
    if not spec:
        return "", ""
    actions, extra = spec
    lua = os.path.join(root, "lua") + os.sep
    options = ('--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@"%swssize-compensate.lua" '
               '--lua-init=@"%swssize-retry.lua"' % (lua, lua))
    if extra:
        options += " " + extra
    profile = ("--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all --in-range=-s1 "
               "--lua-desync=wssize_first_retry --lua-desync=wssize_compensate --in-range=x "
               "--lua-desync=wssize:wsize=1:scale=1 --payload=tls_client_hello %s --new" % actions)
    return options, profile


IGNORED_VARS = set()   # опциональные переменные, которые пришлось считать пустыми (для журнала)


def _subst(text, table, bad, root, blank_standalone=False):
    """Раскрывает %var% / !var!. Неизвестная переменная, стоящая отдельным аргументом (опциональная вставка вроде
    %YoutubeWSProfile%), при blank_standalone заменяется пустой строкой; внутри пути — считается ошибкой."""
    def sub(mm):
        key = (mm.group(1) or mm.group(2)).lower()
        if key in table:
            return table[key]
        src = mm.string
        alone = (mm.start() == 0 or src[mm.start() - 1].isspace()) and (mm.end() == len(src) or src[mm.end()].isspace())
        if blank_standalone and alone:
            IGNORED_VARS.add(key)
            return ""
        bad.append(key)
        return mm.group(0)
    text = re.sub(r"%~dp0", lambda _m: root + os.sep, text, flags=re.I)   # одинарная форма %~dp0
    text = text.replace("%%", "\0")
    text = re.sub(r"%([^%\s]+)%|!([^!\s]+)!", sub, text)
    return text.replace("\0", "%")


def parse_bat(path, root, errors=None, ws_mode=DEFAULT_WS):
    """Аргументы winws2.exe/winws.exe из пресета .bat (список токенов) или None (причина — в errors)."""
    def fail(msg):
        if errors is not None:
            errors.append("%s: %s" % (os.path.basename(path), msg))
        return None

    lines = _read_text(path).splitlines()
    start = next((i for i, l in enumerate(lines)
                  if _ENGINE_RE.search(l) and not l.lstrip().lower().startswith(("rem", "::", "echo"))), None)
    if start is None:
        return fail("не найдена строка запуска winws2.exe/winws.exe")

    sep = os.sep
    table = {"bin": os.path.join(root, "bin") + sep, "lists": os.path.join(root, "lists") + sep,
             "lua": os.path.join(root, "lua") + sep, "~dp0": root + sep,
             "gamefilter": "12", "gamefiltertcp": "12", "gamefilterudp": "12"}
    ws_opts, ws_profile = youtube_ws_vars(ws_mode, root)
    table["youtubewsoptions"], table["youtubewsprofile"] = ws_opts, ws_profile
    # переменные, заданные в самом bat до строки запуска: set "LUA=%~dp0lua\"
    for l in lines[:start]:
        m = _SET_RE.match(l)
        if m:
            probe_bad = []
            val = _subst(m.group(2), table, probe_bad, root)
            if not probe_bad:
                if m.group(1).lower() in ("bin", "lists", "lua") and not val.endswith(("\\", "/")):
                    val += sep
                table[m.group(1).lower()] = val

    buf, j, cont = [], start, True
    while j < len(lines) and cont:
        l = lines[j].rstrip()
        j += 1
        if buf and not l.strip():          # пустая строка внутри цепочки «^» — продолжаем
            continue
        cont = l.endswith("^")
        buf.append(l[:-1] if cont else l)
    joined = " ".join(buf)
    m = re.search(r'winws2?\.exe"?\s*', joined, re.I)
    rest = joined[m.end():]

    bad = []
    rest = _subst(rest, table, bad, root, blank_standalone=True)
    if bad:
        return fail("неизвестная переменная %s" % ", ".join("%" + b + "%" for b in sorted(set(bad))))
    tokens = [t for t in split_args(rest) if not t.startswith((">", "2>", "<"))]
    if not tokens or not any(t.startswith(("--wf-", "--filter-", "--lua-")) for t in tokens):
        return fail("после имени движка нет аргументов")
    return tokens


def load_strategies(root, errors=None, ws_mode=DEFAULT_WS):
    """Все пресеты general*.bat: [{"name", "args", "bat", "ws"}]. Причины пропуска — в errors."""
    out = []
    for f in sorted(os.listdir(root), key=lambda x: x.lower().rsplit(".", 1)[0]):
        if f.lower().startswith("general") and f.lower().endswith(".bat"):
            args = parse_bat(os.path.join(root, f), root, errors, ws_mode)
            if args:
                out.append({"name": f[:-4] + ("" if ws_mode == DEFAULT_WS else " [%s]" % ws_mode),
                            "args": args, "bat": f, "ws": ws_mode})
    return out


# ---------------------------------------------------------------- пользовательские списки (Telegram)

def _write_lines(path, lines):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\r\n") as f:
        f.write("\n".join(lines) + "\n")


def _read_lines(path):
    return [l.rstrip("\r\n") for l in _read_text(path).splitlines()] if os.path.isfile(path) else []


def ensure_user_lists(root):
    """Как service.bat :load_user_lists — пресеты ссылаются на эти файлы, без них winws2 не стартует."""
    lists = os.path.join(root, "lists")
    defaults = {
        "ipset-exclude-user.txt": ["203.0.113.113/32"],
        "list-general-user.txt": ["# Never leave this file empty", "domain.example.abc"],
        "list-exclude-user.txt": ["domain.example.abc"],
    }
    created = []
    for name, lines in defaults.items():
        p = os.path.join(lists, name)
        if not os.path.isfile(p):
            _write_lines(p, lines)
            created.append(name)
    return created


def ensure_telegram_rules(root, enabled):
    """Добавляет/убирает домены и диапазоны Telegram в пользовательские списки zapret."""
    lists = os.path.join(root, "lists")
    ensure_user_lists(root)
    user = os.path.join(lists, "list-general-user.txt")
    drop = {d.lower() for d in TG_DOMAINS}
    lines = [l for l in _read_lines(user) if l.strip().lower() not in drop]
    if enabled:
        lines += TG_DOMAINS
    if not any(l.strip() and not l.lstrip().startswith("#") for l in lines):   # файл не должен быть пустым
        lines += ["domain.example.abc"]
    _write_lines(user, lines)

    ipset = os.path.join(lists, "ipset-all.txt")
    if os.path.isfile(ipset):
        cur = _read_lines(ipset)
        if cur:   # пустой файл = режим «any» (все IP) — его диапазонами Telegram не сужаем
            dropc = set(TG_CIDRS)
            cur = [l for l in cur if l.strip() not in dropc]
            if enabled:
                cur += TG_CIDRS
            _write_lines(ipset, cur)


def check_files(root):
    """Список проблем с файлами пакета (чаще всего WinDivert64.sys удаляет антивирус)."""
    bin_dir = os.path.join(root, "bin")
    problems = []
    if not any(f.lower().endswith(".sys") for f in os.listdir(bin_dir)):
        problems.append("в bin нет WinDivert64.sys — вероятно, его удалил антивирус (Защитник Windows)")
    if not os.path.isdir(os.path.join(root, "lua")):
        problems.append("нет папки lua")
    if not is_ascii(root):
        problems.append("путь содержит не-ASCII символы: %s" % root)
    return problems
