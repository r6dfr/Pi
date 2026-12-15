"""Генерация новых стратегий из параметров уже известных пресетов (без выдумывания синтаксиса).

Поддерживаются оба формата:
  * zapret2 / winws2.exe:  --lua-desync=multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google
  * zapret  / winws.exe:   --dpi-desync=fake,multisplit --dpi-desync-split-pos=1 ...
Мутации работают по плоскому списку аргументов: разделители блоков (--new, --name=...) остаются на месте.
Трогаются только TCP-блоки с десинхронизацией; UDP/QUIC/Discord/игровые блоки неизменны.
"""
import random

LUA = "--lua-desync="
OLD_SKIP = ("--dpi-desync-fake-quic", "--dpi-desync-fake-discord", "--dpi-desync-fake-stun",
            "--dpi-desync-fake-unknown-udp", "--dpi-desync-any-protocol", "--dpi-desync-cutoff")
OLD_NUM = {"--dpi-desync-repeats": (1, 12), "--dpi-desync-autottl": (1, 5),
           "--dpi-desync-ttl": (1, 12), "--dpi-desync-split-seqovl": (1, 1000)}
RANGE_KEYS = ("--out-range=", "--in-range=")


def kv(tok):
    if tok.startswith("--") and "=" in tok:
        k, v = tok.split("=", 1)
        return k, v
    return tok, None


def _is_boundary(t):
    return t == "--new" or t.startswith("--new=") or t.startswith("--name=")


def blocks(args):
    """Делит плоский список на блоки (профили). Новый блок открывают: --new, --name=..., а также второй
    --filter-tcp=/--filter-udp= внутри уже начатого блока. join(blocks(x)) == x."""
    out, cur = [], []
    for t in args:
        dup_filter = t.startswith(("--filter-tcp=", "--filter-udp=")) and \
            any(x.startswith(t.split("=", 1)[0] + "=") for x in cur)
        if (_is_boundary(t) or dup_filter) and any(not _is_boundary(x) for x in cur):
            out.append(cur)
            cur = []
        cur.append(t)
    out.append(cur)
    return out


def join(bl):
    return [t for b in bl for t in b]


def _tcp_ports(b):
    for t in b:
        if t.startswith("--filter-tcp="):
            return t.split("=", 1)[1]
    return None


def _is_tcp_desync(b):
    ports = _tcp_ports(b)
    if ports is None or ports == "12":      # 12 — заглушка игрового фильтра
        return False
    if any("wssize" in t or t == "--name=GooglevideoWS" for t in b):   # профиль YouTube WS — служебный, не трогаем
        return False
    return any(t.startswith(LUA) or t.startswith("--dpi-desync=") for t in b)


# ---------------------------------------------------------------- пулы значений

def parse_lua(tok):
    """'--lua-desync=fake:blob=x:repeats=6' -> ('fake', [('blob','x'), ('repeats','6')])"""
    parts = tok[len(LUA):].split(":")
    params = []
    for p in parts[1:]:
        if "=" in p:
            k, v = p.split("=", 1)
            params.append((k, v))
        else:
            params.append((p, None))
    return parts[0], params


def build_lua(func, params):
    return LUA + ":".join([func] + [k if v is None else "%s=%s" % (k, v) for k, v in params])


def build_pool(strategies):
    pool = {"tokens": set(), "params": {}, "ranges": set(), "old": {}}
    for s in strategies:
        for b in blocks(s["args"]):
            if not _is_tcp_desync(b):
                continue
            for t in b:
                if t.startswith(LUA):
                    pool["tokens"].add(t)
                    func, params = parse_lua(t)
                    for k, v in params:
                        if v is not None:
                            pool["params"].setdefault((func, k), set()).add(v)
                elif t.startswith(RANGE_KEYS):
                    pool["ranges"].add(t)
                else:
                    k, v = kv(t)
                    if v is not None and k.startswith("--dpi-desync") and k not in OLD_SKIP:
                        pool["old"].setdefault(k, set()).add(v)
    return pool


# ---------------------------------------------------------------- мутации

def _mutate_lua_token(tok, pool, rnd):
    func, params = parse_lua(tok)
    op = rnd.random()
    idx = [i for i, (_k, v) in enumerate(params) if v is not None]
    if op < 0.45 and idx:                                   # значение параметра из пула
        i = rnd.choice(idx)
        k = params[i][0]
        vals = sorted(pool["params"].get((func, k), []))
        if vals:
            params[i] = (k, rnd.choice(vals))
    elif op < 0.75 and idx:                                 # небольшое изменение числа
        i = rnd.choice(idx)
        k, v = params[i]
        if v.lstrip("-").isdigit() and abs(int(v)) <= 5000:
            n = int(v)
            step = rnd.choice([-8, -4, -2, -1, 1, 2, 4, 8] if k == "seqovl" else [-2, -1, 1, 2])
            nn = n + step
            if nn >= 1 or n < 0:
                params[i] = (k, str(nn))
    elif op < 0.9:                                          # добавить параметр, который у этой функции встречался
        have = {k for k, _ in params}
        cand = [(f, k) for (f, k) in pool["params"] if f == func and k not in have]
        if cand:
            f, k = rnd.choice(cand)
            params.append((k, rnd.choice(sorted(pool["params"][(f, k)]))))
    else:                                                   # убрать необязательный параметр (blob оставляем)
        opt = [i for i, (k, _v) in enumerate(params) if k not in ("blob", "pos", "host")]
        if opt:
            params.pop(rnd.choice(opt))
    return build_lua(func, params)


def _mutate_block_lua(b, pool, rnd):
    luas = [i for i, t in enumerate(b) if t.startswith(LUA)]
    if not luas:
        return
    op = rnd.random()
    if op < 0.5:                                            # изменить параметры одного вызова
        i = rnd.choice(luas)
        b[i] = _mutate_lua_token(b[i], pool, rnd)
    elif op < 0.65 and pool["tokens"]:                      # подменить вызов целиком на известный из другого пресета
        b[rnd.choice(luas)] = rnd.choice(sorted(pool["tokens"]))
    elif op < 0.8 and pool["tokens"] and len(luas) < 4:     # добавить ещё один известный вызов
        b.insert(rnd.choice(luas) + rnd.choice([0, 1]), rnd.choice(sorted(pool["tokens"])))
    elif op < 0.9 and len(luas) > 1:                        # убрать один вызов
        b.pop(rnd.choice(luas))
    elif pool["ranges"]:                                    # окно пакетов (--out-range / --in-range)
        rng = sorted(pool["ranges"])
        j = next((i for i, t in enumerate(b) if t.startswith(RANGE_KEYS)), None)
        if j is not None:
            b[j] = rnd.choice(rng)
        else:
            b.insert(luas[0], rnd.choice(rng))


def _mutate_block_old(b, pool, rnd):
    keys = [i for i, t in enumerate(b)
            if kv(t)[1] is not None and kv(t)[0].startswith("--dpi-desync") and kv(t)[0] not in OLD_SKIP]
    op = rnd.random()
    if op < 0.45 and keys:
        i = rnd.choice(keys)
        k, _v = kv(b[i])
        vals = sorted(pool["old"].get(k, []))
        if vals:
            b[i] = "%s=%s" % (k, rnd.choice(vals))
    elif op < 0.70 and keys:
        i = rnd.choice(keys)
        k, v = kv(b[i])
        if k in OLD_NUM and v.lstrip("-").isdigit():
            lo, hi = OLD_NUM[k]
            b[i] = "%s=%d" % (k, min(hi, max(lo, int(v) + rnd.choice([-2, -1, 1, 2]))))
    elif op < 0.88:
        present = {kv(t)[0] for t in b}
        cand = [k for k in pool["old"] if k not in present]
        if cand:
            k = rnd.choice(cand)
            b.append("%s=%s" % (k, rnd.choice(sorted(pool["old"][k]))))
    else:
        opt = [i for i in keys if kv(b[i])[0] != "--dpi-desync"]
        if opt:
            b.pop(rnd.choice(opt))


def mutate(args, pool, rnd=random):
    bl = [list(b) for b in blocks(args)]
    idx = [i for i, b in enumerate(bl) if _is_tcp_desync(b)]
    if not idx:
        return None
    # блоки с портом 443 важнее (YouTube/общий список)
    pref = [i for i in idx if "443" in (_tcp_ports(bl[i]) or "")] or idx
    for _ in range(rnd.choice([1, 1, 2, 3])):
        b = bl[rnd.choice(pref)]
        if any(t.startswith(LUA) for t in b):
            _mutate_block_lua(b, pool, rnd)
        else:
            _mutate_block_old(b, pool, rnd)
    return join(bl)


def generate(parents, pool, tried, n, rnd=random):
    """parents: [(args, вес)] → до n новых уникальных наборов аргументов."""
    out, seen = [], set(tried)
    weights = [max(1, w) ** 2 for _a, w in parents]
    attempts = 0
    while len(out) < n and attempts < n * 40 and parents:
        attempts += 1
        parent = rnd.choices(parents, weights=weights)[0][0]
        child = mutate(parent, pool, rnd)
        if child is None:
            continue
        key = tuple(child)
        if key not in seen:
            seen.add(key)
            out.append(child)
    return out
