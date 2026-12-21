"""sbhub: общий демон sing-box для нескольких ботов и сервисов на одном устройстве.

Панель управления VPN живёт здесь: подписки (ссылка, HWID, устройство) хранятся только в sbhub и управляются через пульт в
Telegram, командную строку и HTTP API. Программы подписок не знают: каждая просит доступ (профиль) к подписке по имени, админ
одобряет запрос, программа получает СВОЙ локальный порт socks5/http и СВОЙ набор серверов с автоподбором рабочего. Один процесс
sing-box обслуживает все профили. Всё хранится в data/hub.json, после перезапуска демона поднимается само. HTTP API:
127.0.0.1:20900 (только локально), клиент для программ: sbhub_client.py.

Команды (из папки sbhub):
    python hub.py install                      скачать sing-box в bin/
    python hub.py run                          запустить демон (для supervisor)
    python hub.py sub add ИМЯ ССЫЛКА [--hwid X --os X --os-version X --model X]   добавить или обновить подписку
    python hub.py sub list | sub refresh ИМЯ | sub remove ИМЯ
    python hub.py hwid [ЗНАЧЕНИЕ|-] [--os X --os-version X --model X]   общий HWID для всех подписок (- сбрасывает)
    python hub.py requests | approve ИМЯ | deny ИМЯ                запросы программ на доступ
    python hub.py add ИМЯ --sub ПОДПИСКА [--port N]               добавить профиль вручную (или ИМЯ ССЫЛКА)
    python hub.py list | remove ИМЯ

supervisor:
    [program:sbhub]
    command=/root/venv/bin/python -u /sdcard/Shared/sbhub/hub.py run
    autorestart=true
Зависимость: requests."""
import argparse
import atexit
import hashlib
import io
import json
import logging
import os
import platform
import re
import signal
import socket
import subprocess
import sys
import tarfile
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import urlsplit

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
import envfile  # noqa: E402

envfile.load()                  # переменные из .env должны быть загружены до остальных модулей
import monitor  # noqa: E402
import selfupdate  # noqa: E402
import subparse  # noqa: E402
import tgbot  # noqa: E402
import wifi  # noqa: E402
import xray  # noqa: E402

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
BIN = ROOT / "bin" / "sing-box"
CONF_HUB, CONF_SB, LOGF = DATA / "hub.json", DATA / "singbox.json", DATA / "singbox.log"
API_PORT = int(os.environ.get("SBHUB_API_PORT") or 20900)
CLASH_PORT = int(os.environ.get("SBHUB_CLASH_PORT") or 20901)
BASE_PORT = int(os.environ.get("SBHUB_BASE_PORT") or 21000)
NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
DEFAULT_CHECK = ["https://www.gstatic.com/generate_204"]
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124 Safari/537.36"

log = logging.getLogger("sbhub")
lock = threading.RLock()
AUTO_APPROVE = os.environ.get("SBHUB_AUTO_APPROVE", "1") == "1"      # 1 (по умолчанию): сервисы доверенные, доступ выдаётся сразу
DENY_SECONDS = 3600                                                  # столько отклонённая программа не может просить снова
RETEST = int(os.environ.get("SBHUB_RETEST") or 900)                  # период поиска сервера с лучшим откликом, с (0: выключено)
PING_HIGH = int(os.environ.get("SBHUB_PING_HIGH") or 850)            # «большой пинг»: средний отклик на проверочный адрес, мс
RETEST_FAST = int(os.environ.get("SBHUB_RETEST_FAST") or 120)        # период поиска, пока у текущего сервера большой пинг, с (0: выключено)
PROBES = max(1, int(os.environ.get("SBHUB_PROBES") or 4))            # проверок серверов одновременно (на весь демон)
BAN = int(os.environ.get("SBHUB_BAN") or 3600)                       # на сколько секунд откладывается неподошедший сервису сервер
banned = {}                                                          # профиль -> {ключ сервера: до какого времени}
other_locks = {}
probe_slots = threading.BoundedSemaphore(PROBES)
rank_now = threading.Event()                                         # внеочередной поиск лучшего сервера
slow = {}                                                            # профиль -> у текущего сервера большой пинг
rank = {}                                                            # профиль -> {ключ сервера: отклик} последнего замера
NET_PROBES = ("1.1.1.1", "8.8.8.8", "77.88.8.8")                     # по ним отличаем «нет сети» от «лежат серверы»
cfg = {"profiles": {}, "subs": {}, "requests": {}, "tg": {}}
# profiles: имя -> {sub, port, check, keepalive, last}; subs: имя -> {url, hwid, device};
# requests: имя профиля -> {sub, state, ts, check, keepalive, port}; tg: {token, admins, via, notify}
subnodes = {}                     # подписка -> [(outbound, название)]
nodes = {}                        # профиль -> [(outbound, название)] (серверы его подписки)
ptags = {}                        # имя -> теги серверов в запущенном sing-box
keys = {}                         # тег -> ключ сервера (для запоминания выбора между перезапусками)
names = {}                        # тег -> название сервера
cur = {}                          # имя -> выбранный тег
applied = [""]
proc = None
logf = None
fo_locks = {}
api = requests.Session()
api.trust_env = False
api.mount("http://", requests.adapters.HTTPAdapter(pool_maxsize=32))


class ApiError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


# ───────────────────── хранение ─────────────────────
def load():
    try:
        cfg.update(json.loads(CONF_HUB.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        pass
    for k in ("profiles", "subs", "requests", "tg"):
        cfg.setdefault(k, {})
    migrate()


def migrate():
    """Старый формат: ссылка подписки лежала в профиле. Теперь подписки хранятся отдельно, профиль ссылается на подписку по
    имени (имя подписки = имя профиля, у которого она была)."""
    changed = False
    for n, p in cfg["profiles"].items():
        if "url" in p:
            sub = p.get("sub") or n
            s = cfg["subs"].setdefault(sub, {})
            s["url"] = p.pop("url")
            for k in ("hwid", "device"):
                v = p.pop(k, None)
                if v is not None:
                    s[k] = v
            p["sub"], changed = sub, True
    if changed:
        save()


def write_atomic(path, text):
    """Обрыв во время записи не должен портить файл: пишем рядом и подменяем."""
    DATA.mkdir(exist_ok=True)
    tmp = path.with_name(f"{path.name}.{threading.get_ident()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)                     # в файлах токен бота, ссылки подписок и ключи серверов
    except OSError:
        pass
    os.replace(tmp, path)


def save():
    write_atomic(CONF_HUB, json.dumps(cfg, ensure_ascii=False, indent=1))


def sub_auth(s):
    """HWID и данные устройства подписки: свои, а если не заданы, то общие для всех (cfg hwid и device)."""
    dev = {**(cfg.get("device") or {}), **(s.get("device") or {})}
    return s.get("hwid") or cfg.get("hwid") or None, dev or None


def load_sub(sub, fetch=True):
    """Серверы подписки: свежие из сети, а при сбое (или fetch=False) сохранённый список."""
    cache = DATA / f"nodes-{sub}.json"
    s = cfg["subs"].get(sub) or {}
    if fetch and s.get("url"):
        try:
            got, skipped = subparse.fetch_subscription(s["url"], *sub_auth(s))
            if all(o.get("server") in ("0.0.0.0", "127.0.0.1") for o, _ in got):
                raise RuntimeError("вместо серверов заглушки")
            write_atomic(cache, json.dumps(got, ensure_ascii=False))
            log.info("[подписка %s] серверов %d, пропущено %d", sub, len(got), skipped)
            return got
        except Exception as e:  # noqa: BLE001
            log.warning("[подписка %s] не загрузилась, беру сохранённый список: %s", sub, clean_err(e, s["url"])[:200])
    try:
        return json.loads(cache.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []


def clean_err(e, url=None):
    """Текст ошибки без ссылки подписки (в адресе бывает секретный токен)."""
    s = f"{type(e).__name__}: {e}"
    return s.replace(url, "***") if url else s


def free_port(used):
    for p in range(BASE_PORT, BASE_PORT + 500):
        if p in used or p in (API_PORT, CLASH_PORT):
            continue
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", p)) != 0:
                return p
    raise ApiError(503, "нет свободных портов")


# ───────────────────── sing-box ─────────────────────
def alive():
    return proc is not None and proc.poll() is None


def call(method, path, **kw):
    return api.request(method, f"http://127.0.0.1:{CLASH_PORT}{path}", timeout=kw.pop("timeout", 10), **kw)


def kill_orphans():
    """Убивает sing-box с нашим конфигом, оставшийся от прошлого запуска: он держит порты и отвечает вместо нового."""
    mine = str(CONF_SB).encode()
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            cmd = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
        except OSError:
            continue
        if cmd and cmd[0].endswith(b"sing-box") and mine in cmd:
            try:
                os.kill(int(pid), signal.SIGKILL)
            except OSError:
                pass
    time.sleep(0.5)


def stop():
    global proc, logf
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
    proc = None
    if logf:
        logf.close()
        logf = None
    kill_orphans()


def start():
    global proc, logf
    stop()
    if not BIN.exists():
        raise RuntimeError(f"нет {BIN}: запусти python hub.py install")
    logf = open(LOGF, "ab")
    proc = subprocess.Popen([str(BIN), "run", "-c", str(CONF_SB)], stdout=logf, stderr=subprocess.STDOUT, cwd=str(ROOT))
    for _ in range(25):
        time.sleep(1)
        if proc.poll() is not None:
            break
        try:
            if call("GET", "/version", timeout=2).ok:
                return True
        except requests.RequestException:
            pass
    log.error("sing-box не запустился, смотри %s", LOGF)
    stop()
    return False


def build():
    """Пишет конфиг sing-box по всем профилям и проверяет его самим sing-box; отвергнутые серверы выбрасываются.
    -> подпись набора серверов или None, если серверов нет."""
    flat = [[n, o, nm] for n in sorted(cfg["profiles"]) for o, nm in nodes.get(n, []) if xray.usable(o)]
    for _ in range(80):
        if not flat:
            return None
        per, outs, k, nm_ = {}, [], {}, {}
        for i, (n, o, nm) in enumerate(flat):
            tag = f"{n}-{i:03d}"
            outs.append({**xray.local(o), "tag": tag})
            per.setdefault(n, []).append(tag)
            k[tag], nm_[tag] = json.dumps(o, sort_keys=True), nm
        default = {n: next((t for t in tg if k[t] == cfg["profiles"][n].get("last")), tg[0]) for n, tg in per.items()}
        act = sorted(per)
        inb = [{"type": "mixed", "tag": f"in-{n}", "listen": "127.0.0.1", "listen_port": cfg["profiles"][n]["port"]}
               for n in act]
        route = {"rules": [{"inbound": [f"in-{n}"], "outbound": f"sel-{n}"} for n in act], "final": "direct"}
        sels = [{"type": "selector", "tag": f"sel-{n}", "outbounds": per[n], "default": default[n]} for n in act]
        conf = {"log": {"level": "warn", "timestamp": True},
                "dns": {"servers": [{"tag": "dns", "address": "1.1.1.1", "detour": "direct"}], "strategy": "ipv4_only"},
                "inbounds": inb, "outbounds": outs + sels + [{"type": "direct", "tag": "direct"}], "route": route,
                "experimental": {"clash_api": {"external_controller": f"127.0.0.1:{CLASH_PORT}"}}}
        DATA.mkdir(exist_ok=True)
        CONF_SB.write_text(json.dumps(conf, ensure_ascii=False), encoding="utf-8")
        r = subprocess.run([str(BIN), "check", "-c", str(CONF_SB)], capture_output=True, text=True, timeout=90)
        if r.returncode == 0:
            ptags.clear()
            ptags.update(per)
            keys.clear()
            keys.update(k)
            names.clear()
            names.update(nm_)
            cur.clear()
            cur.update(default)
            xray.run([o for _, o, _ in flat])
            return hashlib.sha1(json.dumps([inb, outs, route], sort_keys=True).encode()).hexdigest()
        out = (r.stdout + r.stderr).strip()
        m = re.search(r"outbounds?\[(\d+)\]", out)
        if not m or int(m[1]) >= len(flat):
            raise RuntimeError("sing-box отклонил конфиг: " + out[-300:])
        _, o, nm = flat[int(m[1])]
        flat = [x for x in flat if x[1] is not o]           # сервер общий: убираем сразу у всех профилей
        for n in nodes:
            nodes[n] = [x for x in nodes[n] if x[0] is not o]
        log.warning("сервер «%s» отклонён sing-box: %s", nm, out[-150:])
    raise RuntimeError("слишком много отклонённых серверов")


def apply():
    """Приводит запущенный sing-box в соответствие с профилями. -> True, если он был перезапущен."""
    with lock:
        sig = build()
        if sig is None:
            stop()
            xray.run([])
            applied[0] = ""
            return False
        if sig == applied[0] and alive():
            return False
        applied[0] = ""
        if not start():
            raise RuntimeError("sing-box не запустился, смотри data/singbox.log")
        applied[0] = sig
        return True


# ───────────────────── выбор сервера ─────────────────────
def proxies_of(n):
    u = f"socks5h://127.0.0.1:{cfg['profiles'][n]['port']}"
    return {"http": u, "https": u}


def checks(n):
    return cfg["profiles"][n].get("check") or DEFAULT_CHECK


def healthy(n):
    """Профиль жив, если открылось большинство его проверочных адресов (любой HTTP-ответ). Адреса проверяются параллельно,
    каждый с одним повтором: один капризный сайт или медленный отклик не бракуют рабочий сервер."""
    if not alive():
        return False

    def one(url):
        for _ in range(2):
            try:
                requests.get(url, proxies=proxies_of(n), timeout=10, headers={"User-Agent": UA})
                return True
            except Exception:  # noqa: BLE001
                pass
        return False

    urls = checks(n)
    with ThreadPoolExecutor(len(urls)) as ex:
        return sum(ex.map(one, urls)) >= len(urls) // 2 + 1


def node_delay(n, tag, urls=None):
    """Суммарный отклик сервера (мс), если открылось большинство проверочных адресов (urls или адреса профиля), иначе None."""
    urls = urls or checks(n)
    need, ok, bad = len(urls) // 2 + 1, [], 0
    for url in urls:
        try:
            with probe_slots:                               # общий лимит: подборы и замеры не забивают канал
                r = call("GET", f"/proxies/{tag}/delay", params={"url": url, "timeout": 3000}, timeout=5)
            d = r.json().get("delay") if r.ok else None
        except (requests.RequestException, ValueError):
            d = None
        if d:
            ok.append(d)
        else:
            bad += 1
        if len(ok) >= need:
            return sum(ok)
        if bad > len(urls) - need:
            return None
    return None


def select(n, tag):
    try:
        ok = call("PUT", f"/proxies/sel-{n}", json={"name": tag}).status_code in (200, 204)
    except requests.RequestException:
        return False
    if ok:
        with lock:
            cur[n] = tag
            if n in cfg["profiles"] and tag in keys:
                cfg["profiles"][n]["last"] = keys[tag]
                save()
    return ok


def online():
    """Есть ли на устройстве сеть (напрямую, без VPN и без DNS)."""
    for host in NET_PROBES:
        try:
            socket.create_connection((host, 443), 3).close()
            return True
        except OSError:
            pass
    return False


def drop(n=None):
    """Закрывает открытые соединения профиля (или все): иначе клиенты висят на мёртвом сервере до своего таймаута."""
    try:
        for c in call("GET", "/connections").json().get("connections") or []:
            if n is None or f"sel-{n}" in c.get("chains", []):
                call("DELETE", f"/connections/{c['id']}")
    except (requests.RequestException, ValueError, KeyError):
        pass


def recheck():
    for n in list(ptags):
        threading.Thread(target=failover, args=(n, True), daemon=True).start()


def bans(n):
    """Ключи серверов, отложенных профилем."""
    return {k for k, t in list(banned.get(n, {}).items()) if t > time.time()}


def other(n):
    """Сервису не подошёл текущий сервер: откладывает его на BAN секунд и переключает на другой рабочий.
    Если другого нет, остаётся прежний. -> True, если переключён."""
    seen = cur.get(n)
    with other_locks.setdefault(n, threading.Lock()):
        if cur.get(n) != seen:                              # пока ждали, сервер уже сменили: второй не откладываем
            return True
        if seen not in keys:
            return False
        banned.setdefault(n, {})[keys[seen]] = time.time() + BAN
        log.info("[%s] сервис просит другой сервер вместо «%s»", n, names.get(seen))
        return bool(failover(n, False, fresh=True))


def failover(n, check=True, fresh=False):
    """Если профиль не открывает свои проверочные адреса, перебирает его серверы по кругу (по PROBES за раз), пока не найдёт
    рабочий. check=False: подобрать без проверки текущего. -> True, если профиль работает; None, если подбор уже идёт
    (результата нет, это не сбой; для вызывающих None так же ложно, как False). fresh=True: ждать идущий подбор и брать
    только неотложенные серверы, при неудаче вернуть прежний."""
    if n not in cfg["profiles"]:
        return False
    lk = fo_locks.setdefault(n, threading.Lock())
    if not lk.acquire(blocking=fresh):
        return None
    try:
        tg = list(ptags.get(n, []))
        if not alive() or not tg:
            return False
        if check and healthy(n):
            return True
        if not online():                                    # нет сети: серверы перебирать бессмысленно
            return None
        log.warning("[%s] ищу рабочий сервер среди %d", n, len(tg))
        i0 = tg.index(cur[n]) + 1 if cur.get(n) in tg else 0
        best = rank.get(n, {})                              # сначала быстрые по последнему замеру, текущий в конце
        ban, old = bans(n), cur.get(n)                      # отложенные берутся, только если остальные не работают
        order = sorted(tg[i0:] + tg[:i0],
                       key=lambda t: (keys.get(t) in ban, t == old, best.get(keys.get(t), 10 ** 9)))
        if fresh:
            order = [t for t in order if keys.get(t) not in ban]
        started = proc
        with ThreadPoolExecutor(PROBES) as ex:
            for i in range(0, len(order), PROBES):
                chunk = order[i:i + PROBES]
                good = sorted((d, t) for d, t in zip(ex.map(lambda t: node_delay(n, t), chunk), chunk) if d)
                for d, tag in good:
                    if select(n, tag) and healthy(n):
                        log.info("[%s] сервер «%s», отклик %d мс", n, names.get(tag), d)
                        drop(n)
                        rank_now.set()                  # аварийный выбор берёт первый рабочий: следом ищем самый быстрый
                        return True
        if fresh and old:
            select(n, old)
        if proc is not started or not online():             # перезапуск sing-box или пропала сеть: результат неверен
            return None
        log.error("[%s] ни один из %d серверов не прошёл проверку", n, len(order))
        return False
    finally:
        lk.release()


def retest(n):
    """Меряет отклик всех серверов профиля и переключается на самый быстрый, если он заметно лучше текущего (меньше на 30% и
    минимум на 40 мс) или текущий не отвечает. Работает и при исправном сервере. -> True, если профиль работает."""
    ban = bans(n)
    tg = [t for t in ptags.get(n, []) if keys.get(t) not in ban]
    if n not in cfg["profiles"] or not alive() or not tg or not online():
        return False
    with ThreadPoolExecutor(PROBES) as ex:
        res = sorted((d, t) for d, t in zip(ex.map(lambda t: node_delay(n, t), tg), tg) if d)
    if not res:
        return False
    rank[n] = {keys.get(t): d for d, t in res}
    old = cur.get(n)
    d_old = next((d for d, t in res if t == old), None)
    d, tag = res[0]
    per = max(1, len(checks(n)) // 2 + 1)                # node_delay суммирует отклики нужного числа адресов
    slow[n] = d_old is not None and d_old / per > PING_HIGH
    if tag == old or not (d_old is None or (d < d_old * 0.7 and d_old - d >= 40)):
        return d_old is not None
    again = node_delay(n, old) if old else None             # повторный замер: разовый скачок не повод менять сервер
    d = node_delay(n, tag)
    if d is None or (again and not (d < again * 0.7 and again - d >= 40)):
        return again is not None
    d_old = again
    lk = fo_locks.setdefault(n, threading.Lock())
    if not lk.acquire(blocking=False):                  # идёт аварийный подбор: не мешаем
        return True
    try:
        if keys.get(tag) in bans(n):                    # отложили, пока шли замеры
            return True
        if not select(n, tag):
            return False
        if not healthy(n):                              # быстрый, но рабочим не оказался: возвращаем прежний
            if old:
                select(n, old)
            return False
        if d_old is None:
            drop(n)
        slow[n] = d / per > PING_HIGH
        log.info("[%s] быстрее сервер «%s»: %d мс вместо %s", n, names.get(tag), d, f"{d_old} мс" if d_old else "нет ответа")
        return True
    finally:
        lk.release()


def ranker():
    """Раз в RETEST секунд и после каждой аварийной смены сервера ищет для каждого профиля сервер с лучшим откликом. Пока у
    текущего сервера какого-либо профиля большой пинг (slow), поиск идёт чаще: раз в RETEST_FAST секунд, пока не найдётся лучший."""
    time.sleep(45)                                      # дать профилям подняться
    while RETEST > 0:
        fast = RETEST_FAST > 0 and any(slow.get(n) for n in cfg["profiles"])
        rank_now.wait(min(RETEST, RETEST_FAST) if fast else RETEST)
        rank_now.clear()
        for n in list(ptags):
            try:
                retest(n)
            except Exception:  # noqa: BLE001
                log.exception("[%s] поиск лучшего сервера не удался", n)


# ───────────────────── подписки, профили, запросы доступа ─────────────────────
def pool():
    """Общий набор серверов всех подписок, одинаковые схлопываются."""
    return list({json.dumps(o, sort_keys=True): (o, nm)
                 for s in sorted(cfg["subs"]) for o, nm in subnodes.get(s, [])}.values())


def assign(n):
    """Каждому профилю достаются серверы всех подписок."""
    nodes[n] = pool()


def info(n):
    p = cfg["profiles"][n]
    u = f"socks5h://127.0.0.1:{p['port']}"
    return {"name": n, "sub": p.get("sub"), "port": p["port"], "socks5h": u, "socks5": u.replace("socks5h", "socks5", 1),
            "server": names.get(cur.get(n)), "servers": len(ptags.get(n, [])), "active": n in ptags and alive()}


def set_sub(name, data):
    """Создаёт или обновляет подписку (url, hwid, device), сразу загружает серверы и раздаёт их всем профилям.
    data.refresh: только перезагрузить. -> {name, servers, profiles}."""
    if not NAME_RE.fullmatch(name):
        raise ApiError(400, "имя подписки: a-z, 0-9, _ и -, до 32 символов")
    with lock:
        old = dict(cfg["subs"].get(name, {}))
    new = dict(old)
    for k in ("url", "hwid", "device"):
        if data.get(k) is not None:
            new[k] = data[k]
    if not new.get("url"):
        raise ApiError(404, "нет такой подписки") if data.get("refresh") else ApiError(400, "нужна ссылка подписки (url)")
    if new != old or data.get("refresh") or not subnodes.get(name):
        try:
            got, _ = subparse.fetch_subscription(new["url"], *sub_auth(new))
        except Exception as e:  # noqa: BLE001
            raise ApiError(502, "подписка не загрузилась: " + clean_err(e, new["url"])[:300])
        if not got:
            raise ApiError(502, "в подписке нет поддерживаемых серверов")
        write_atomic(DATA / f"nodes-{name}.json", json.dumps(got, ensure_ascii=False))
        changed = json.dumps(got, sort_keys=True) != json.dumps(subnodes.get(name), sort_keys=True)
    else:
        got, changed = subnodes[name], False
    with lock:
        cfg["subs"][name], subnodes[name] = new, got
        use = sorted(cfg["profiles"])
        for n in use:
            assign(n)
        save()
        if use and changed:
            try:
                apply()
            except RuntimeError as e:
                raise ApiError(500, str(e))
    return {"name": name, "servers": len(got), "profiles": use}


def delete_sub(name):
    with lock:
        if name not in cfg["subs"]:
            raise ApiError(404, "нет такой подписки")
        if len(cfg["subs"]) == 1 and cfg["profiles"]:
            raise ApiError(409, "это последняя подписка, а профили ещё есть")
        cfg["subs"].pop(name)
        subnodes.pop(name, None)
        for n in cfg["profiles"]:
            assign(n)
        save()
        try:
            if apply():
                recheck()
        except RuntimeError as e:
            raise ApiError(500, str(e))
    try:
        (DATA / f"nodes-{name}.json").unlink()
    except OSError:
        pass


def list_subs():
    """Подписки без ссылок: серверы, есть ли HWID, какие профили используют."""
    return {n: {"servers": len(subnodes.get(n, [])), "hwid": bool(sub_auth(s)[0]),
                "profiles": sorted(cfg["profiles"])}
            for n, s in cfg["subs"].items()}


def list_requests():
    now = time.time()
    return {n: {"sub": r["sub"], "state": r.get("state", "pending"), "age": int(now - r.get("ts", now))}
            for n, r in cfg["requests"].items()}


def request_access(name, sub, body):
    """Программа просит доступ к подписке: запрос ждёт решения админа (пульт в Telegram, hub.py approve). Отклонённая программа
    может просить снова только через DENY_SECONDS."""
    now = time.time()
    with lock:
        r = cfg["requests"].get(name)
        if r and r.get("state") == "denied" and now - r.get("ts", 0) < DENY_SECONDS:
            raise ApiError(403, "доступ отклонён админом sbhub")
        fresh = not r or r.get("state") == "denied" or r.get("sub") != sub
        cfg["requests"][name] = {"sub": sub, "state": "pending", "ts": now if fresh else r.get("ts", now),
                                 **{k: body[k] for k in ("check", "keepalive", "port") if body.get(k) is not None}}
        save()
    if fresh:
        threading.Thread(target=tgbot.request_notice, args=(sys.modules[__name__], name, sub), daemon=True).start()
        log.info("запрос доступа: профиль %s просит подписку %s", name, sub)
    return {"name": name, "pending": True, "sub": sub, "message": "доступ ждёт одобрения админа sbhub"}


def approve(name, sub=None):
    with lock:
        r = cfg["requests"].get(name)
    if not r:
        raise ApiError(404, "нет такого запроса")
    body = {k: r[k] for k in ("check", "keepalive", "port") if r.get(k) is not None}
    body.update(sub=sub or r.get("sub"), wait=False)
    out = register(name, body, approved=True)
    with lock:
        cfg["requests"].pop(name, None)
        save()
    threading.Thread(target=failover, args=(name, True), daemon=True).start()
    return out


def deny(name):
    with lock:
        if name not in cfg["requests"]:
            raise ApiError(404, "нет такого запроса")
        cfg["requests"][name].update(state="denied", ts=time.time())
        save()


def forget_request(name):
    with lock:
        if cfg["requests"].pop(name, None) is None:
            raise ApiError(404, "нет такого запроса")
        save()


def register(name, body, approved=False):
    """Создаёт или обновляет профиль программы (повторный вызов с теми же данными ничего не меняет). Подписка берётся по имени
    (sub); новый профиль или смена подписки ждёт одобрения админа, если не approved и не SBHUB_AUTO_APPROVE. Старый способ
    (url в запросе) работает как раньше: ссылка становится подпиской с именем профиля. Порт назначается сам и остаётся тем же.
    wait=true (по умолчанию): ответ приходит, когда рабочий сервер найден. -> info профиля или {pending: true}."""
    if not NAME_RE.fullmatch(name):
        raise ApiError(400, "имя: a-z, 0-9, _ и -, до 32 символов")
    with lock:
        old = dict(cfg["profiles"].get(name, {}))
    new = dict(old)
    for k in ("check", "keepalive"):
        if k in body:
            new[k] = body[k]
    sub = body.get("sub") or old.get("sub")
    if body.get("url"):
        sub = sub or name
        set_sub(sub, {k: body.get(k) for k in ("url", "hwid", "device")})
    if sub not in cfg["subs"]:
        if sub and (approved or body.get("url")):
            raise ApiError(404, f"нет подписки «{sub}», список: GET /subs")
        sub = None                                      # подписки нет или не указана: единственная берётся сама, иначе выберет админ
    if not sub and cfg["subs"] and (len(cfg["subs"]) == 1 or AUTO_APPROVE or name in cfg["profiles"]):
        sub = sorted(cfg["subs"])[0]                    # единственная подписка; иначе первая по имени (серверы всё равно общие)
    if not sub:
        if approved or AUTO_APPROVE:
            raise ApiError(400, "нужна подписка (sub), список: GET /subs")
        return request_access(name, None, body)
    if name not in cfg["profiles"] and not (approved or AUTO_APPROVE or body.get("url")):
        return request_access(name, sub, body)
    if not pool():
        set_sub(sub, {"refresh": True})
    new["sub"] = sub
    with lock:
        used = {p["port"] for k, p in cfg["profiles"].items() if k != name}
        port = body.get("port") or old.get("port") or free_port(used)
        if port in used or port in (API_PORT, CLASH_PORT):
            raise ApiError(409, f"порт {port} занят")
        new["port"] = port
        cfg["profiles"][name] = new
        assign(name)
        save()
        try:
            apply()
        except RuntimeError as e:
            raise ApiError(500, str(e))
    ready = bool(failover(name, True)) if body.get("wait", True) else False
    return {**info(name), "ready": ready}


def unregister(name):
    with lock:
        if name not in cfg["profiles"]:
            raise ApiError(404, "нет такого профиля")
        for d in (cfg["profiles"], nodes, ptags, cur):
            d.pop(name, None)
        save()
        apply()


def same_servers(a, b):
    """Тот же набор серверов (порядок и названия не в счёт): тогда sing-box не перезапускаем."""
    key = lambda items: {json.dumps(o, sort_keys=True) for o, _ in items or []}
    return key(a) == key(b)


def refresh_all():
    changed = False
    for s in list(cfg["subs"]):
        got = load_sub(s)
        if got and not same_servers(got, subnodes.get(s)):
            subnodes[s], changed = got, True
    if changed:
        for n in list(cfg["profiles"]):
            assign(n)
        if apply():
            recheck()


def report_outage(began):
    """Оповещение о пропаже интернета. Пока сети нет, отправить нечем, поэтому сообщение уходит после её возврата."""
    ended = time.time()
    text = (f"📡 На устройстве пропадал интернет: {time.strftime('%d.%m %H:%M', time.localtime(began))} – "
            f"{time.strftime('%H:%M', time.localtime(ended))} (около {max(1, round((ended - began) / 60))} мин).")
    for _ in range(10):                                  # VPN после возврата сети поднимается не сразу
        if tgbot.notify(sys.modules[__name__], text):
            return
        time.sleep(30)


def maintenance():
    """Каждые 15 с: следить за сетью, поднять упавший или зависший sing-box; раз в минуту проверить профили (keepalive);
    раз в 8 ч обновить подписки."""
    t_check = t_sub = time.time()
    net, hung, lost, kicked = True, 0, 0.0, 0.0
    while True:
        time.sleep(15)
        try:
            up = online()
            if up != net:
                net = up
                if up:
                    log.info("сеть вернулась, проверяю профили")
                    drop()
                    recheck()
                    t_check = time.time()
                    if time.time() - lost >= 60:         # секундные обрывы не считаются
                        threading.Thread(target=report_outage, args=(lost,), daemon=True).start()
                else:
                    lost = time.time()
                    log.warning("на устройстве нет сети, жду")
                    if wifi.SSH:
                        log.warning("Wi-Fi: %s", wifi.state())
            if wifi.SSH and wifi.AFTER > 0 and not up and time.time() - max(lost, kicked) >= wifi.AFTER:
                log.warning("сети нет %d с, переподключаю Wi-Fi (%s)", time.time() - lost, wifi.state())
                kicked = time.time()
                wifi.reconnect()
            if alive():
                try:
                    hung = 0 if call("GET", "/version", timeout=5).ok else hung + 1
                except requests.RequestException:
                    hung += 1
                if hung >= 3:
                    log.error("sing-box не отвечает, перезапускаю")
                    with lock:
                        stop()
                    hung = 0
            if cfg["profiles"] and not alive() and apply():
                recheck()
            if xray.revive():
                log.warning("xray перезапущен")
            if up and time.time() - t_check > 60:
                t_check = time.time()
                for n in list(ptags):
                    if cfg["profiles"].get(n, {}).get("keepalive", True):
                        monitor.record(n, failover(n))
            if up and time.time() - t_sub > 8 * 3600:
                t_sub = time.time()
                refresh_all()
        except Exception:  # noqa: BLE001
            log.exception("плановая проверка не удалась")


# ───────────────────── HTTP API ─────────────────────
def need(n):
    if n not in cfg["profiles"]:
        raise ApiError(404, "нет такого профиля")


def hwid_set(body):
    """Общий HWID и данные устройства для всех подписок (подписка может иметь свои). Пустой hwid сбрасывает. Серверы подписок
    перезагружаются в фоне."""
    with lock:
        if "hwid" in body:
            cfg["hwid"] = str(body["hwid"] or "").strip()
        if "device" in body:
            cfg["device"] = {k: v for k, v in (body["device"] or {}).items() if v}
        save()
    threading.Thread(target=refresh_all, daemon=True).start()
    return {"hwid": bool(cfg.get("hwid")), "device": cfg.get("device") or {}}


def tg_set(body):
    """Настройка пульта в Telegram: token, admins (список id), via (профиль для выхода в Telegram, "" — напрямую)."""
    t = dict(cfg.get("tg") or {})
    if "admins" in body:
        try:
            t["admins"] = [int(x) for x in body["admins"]]
        except (TypeError, ValueError):
            raise ApiError(400, "admins: список числовых id")
    if "via" in body:
        if body["via"] and body["via"] != "auto" and body["via"] not in cfg["profiles"]:
            raise ApiError(404, "нет такого профиля для via")
        t["via"] = body["via"] or ""
    if body.get("token"):
        t["token"] = str(body["token"]).strip()
    if not t.get("token"):
        raise ApiError(400, "нужен token бота")
    if body.get("token") or "via" in body:
        try:
            bot = tgbot.check_token(sys.modules[__name__], t["token"], t.get("via"))
        except RuntimeError as e:
            raise ApiError(502, f"токен не принят или Telegram недоступен: {e}")
    else:
        bot = None
    with lock:
        cfg["tg"] = t
        save()
    return {"bot": bot, "admins": t.get("admins", []), "via": t.get("via", "")}


def route(m, p, body):
    if p == ["status"] and m == "GET":
        return 200, {"running": alive(), "profiles": {n: info(n) for n in list(cfg["profiles"])},
                     "subs": len(cfg["subs"]), "requests": len(cfg["requests"])}
    if p == ["refresh"] and m == "POST":
        refresh_all()
        return 200, {"ok": True}
    if p[:1] == ["subs"]:
        if len(p) == 1 and m == "GET":
            return 200, {"subs": list_subs()}
        if len(p) == 2 and m == "PUT":
            return 200, set_sub(p[1], body)
        if len(p) == 2 and m == "DELETE":
            delete_sub(p[1])
            return 200, {"ok": True}
        if len(p) == 3 and p[2] == "refresh" and m == "POST":
            return 200, set_sub(p[1], {"refresh": True})
    if p[:1] == ["requests"]:
        if len(p) == 1 and m == "GET":
            return 200, {"requests": list_requests()}
        if len(p) == 3 and p[2] == "approve" and m == "POST":
            return 200, approve(p[1], body.get("sub"))
        if len(p) == 3 and p[2] == "deny" and m == "POST":
            deny(p[1])
            return 200, {"ok": True}
        if len(p) == 2 and m == "DELETE":
            forget_request(p[1])
            return 200, {"ok": True}
    if p == ["hwid"]:
        if m == "PUT":
            return 200, hwid_set(body)
        if m == "GET":
            return 200, {"hwid": bool(cfg.get("hwid")), "device": cfg.get("device") or {}}
    if p == ["tg"]:
        if m == "PUT":
            return 200, tg_set(body)
        if m == "DELETE":
            with lock:
                cfg["tg"] = {}
                save()
            return 200, {"ok": True}
        if m == "GET":
            t = tgbot.effective(sys.modules[__name__])
            return 200, {"enabled": bool(t.get("token")), "admins": t.get("admins", []), "via": t.get("via", ""),
                         "notify": t.get("notify", True)}
    if len(p) >= 2 and p[0] == "profiles":
        n = p[1]
        if len(p) == 2:
            if m == "PUT":
                out = register(n, body)
                return (202 if out.get("pending") else 200), out
            need(n)
            if m == "DELETE":
                unregister(n)
                return 200, {"ok": True}
            if m == "GET":
                return 200, info(n)
        elif len(p) == 3:
            need(n)
            if p[2] == "failover" and m == "POST":
                return 200, {"ok": bool(failover(n, body.get("check", True))), **info(n)}
            if p[2] == "other" and m == "POST":
                return 200, {"ok": other(n), **info(n)}
            if p[2] == "nodes" and m == "GET":
                return 200, {"nodes": [{"tag": t, "name": names.get(t), "current": t == cur.get(n)}
                                       for t in ptags.get(n, [])]}
            if p[2] == "select" and m == "POST":
                if body.get("tag") not in ptags.get(n, []):
                    raise ApiError(400, "нет такого сервера (теги: GET /profiles/ИМЯ/nodes)")
                return 200, {"ok": select(n, body["tag"]), **info(n)}
    raise ApiError(404, "нет такого запроса")


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _do(self, method):
        try:
            parts = [x for x in urlsplit(self.path).path.split("/") if x]
            size = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(size) or b"{}") if size else {}
            code, out = route(method, parts, body)
        except ApiError as e:
            code, out = e.code, {"error": str(e)}
        except Exception as e:  # noqa: BLE001
            log.exception("ошибка API")
            code, out = 500, {"error": f"{type(e).__name__}: {e}"}
        data = json.dumps(out, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._do("GET")

    def do_PUT(self):
        self._do("PUT")

    def do_POST(self):
        self._do("POST")

    def do_DELETE(self):
        self._do("DELETE")


# ───────────────────── запуск и утилиты ─────────────────────
def boot():
    xray.kill_orphans()
    for s in list(cfg["subs"]):
        subnodes[s] = load_sub(s)
    for n in list(cfg["profiles"]):
        assign(n)
    try:
        apply()
    except Exception:  # noqa: BLE001
        log.exception("sing-box не поднялся")
    recheck()
    for n, r in list(cfg["requests"].items()):           # запросы, дожидавшиеся админа, при автодоступе выдаются сразу
        if AUTO_APPROVE and r.get("state", "pending") == "pending":
            try:
                approve(n)
            except ApiError as ex:
                log.warning("запрос %s не одобрен: %s", n, ex)


def run():
    DATA.mkdir(exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", datefmt="%d.%m %H:%M:%S",
                        handlers=[logging.StreamHandler(),
                                  RotatingFileHandler(DATA / "hub.log", maxBytes=5_000_000, backupCount=2, encoding="utf-8")])
    load()
    srv = ThreadingHTTPServer(("127.0.0.1", API_PORT), H)
    srv.daemon_threads = True
    atexit.register(stop)
    atexit.register(xray.stop)
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))
    threading.Thread(target=boot, daemon=True).start()
    threading.Thread(target=maintenance, daemon=True).start()
    threading.Thread(target=ranker, daemon=True).start()
    tgbot.start(sys.modules[__name__])
    threading.Thread(target=selfupdate.report, args=(sys.modules[__name__],), daemon=True).start()
    if os.environ.get("SBHUB_MONITOR", "1") != "0":
        threading.Thread(target=monitor.run, args=(sys.modules[__name__],), daemon=True).start()
    log.info("sbhub: API на 127.0.0.1:%d", API_PORT)
    srv.serve_forever()


def install():
    arch = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64", "armv7l": "armv7"}.get(
        platform.machine().lower())
    if not arch:
        sys.exit(f"Неизвестная архитектура {platform.machine()}")
    best = None
    for page in range(1, 8):
        rels = requests.get("https://api.github.com/repos/SagerNet/sing-box/releases",
                            params={"per_page": 100, "page": page}, timeout=30).json()
        for r in rels:
            m = re.fullmatch(r"v1\.11\.(\d+)", r["tag_name"])
            if m and not r["prerelease"] and (best is None or int(m[1]) > best[0]):
                best = (int(m[1]), r)
        if best or not rels:
            break
    if not best:
        sys.exit("Релизы sing-box 1.11 не найдены")
    rel = best[1]
    want = f"sing-box-{rel['tag_name'][1:]}-linux-{arch}.tar.gz"
    asset = next((a for a in rel["assets"] if a["name"] == want), None)
    if not asset:
        sys.exit(f"Нет файла {want}")
    print("Скачиваю", want)
    data = requests.get(asset["browser_download_url"], timeout=300).content
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        member = next(m for m in tf.getmembers() if m.name.split("/")[-1] == "sing-box" and m.isfile())
        BIN.parent.mkdir(exist_ok=True)
        BIN.write_bytes(tf.extractfile(member).read())
    os.chmod(BIN, 0o755)
    print(subprocess.run([str(BIN), "version"], capture_output=True, text=True).stdout.strip())


def install_xray():
    """Xray нужен только для серверов с транспортом xhttp."""
    name = {"aarch64": "arm64-v8a", "arm64": "arm64-v8a", "x86_64": "64", "amd64": "64", "armv7l": "arm32-v7a"}.get(
        platform.machine().lower())
    if not name:
        sys.exit(f"Неизвестная архитектура {platform.machine()}")
    url = f"https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-{name}.zip"
    print("Скачиваю", url)
    r = requests.get(url, timeout=300)          # прямая ссылка: у api.github.com есть лимит запросов
    r.raise_for_status()
    xray.BIN.parent.mkdir(exist_ok=True)
    tmp = xray.BIN.with_suffix(".new")
    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        tmp.write_bytes(z.read("xray"))
    os.chmod(tmp, 0o755)
    os.replace(tmp, xray.BIN)
    print(subprocess.run([str(xray.BIN), "version"], capture_output=True, text=True).stdout.strip())


def cli_call(method, path, body=None):
    r = api.request(method, f"http://127.0.0.1:{API_PORT}{path}", json=body, timeout=240)
    print(json.dumps(r.json(), ensure_ascii=False, indent=1))
    return r.json()


def main():
    ap = argparse.ArgumentParser(description="sbhub: общий демон sing-box")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("install")
    sub.add_parser("install-xray")
    sub.add_parser("run")
    a = sub.add_parser("add")
    a.add_argument("name")
    a.add_argument("url", nargs="?")
    a.add_argument("--sub", help="имя подписки")
    a.add_argument("--port", type=int)
    sub.add_parser("list")
    s = sub.add_parser("sub", help="подписки: add, list, refresh, remove")
    s.add_argument("action", choices=["add", "list", "refresh", "remove"])
    s.add_argument("name", nargs="?")
    s.add_argument("url", nargs="?")
    s.add_argument("--hwid")
    s.add_argument("--os")
    s.add_argument("--os-version")
    s.add_argument("--model")
    w = sub.add_parser("hwid", help="общий HWID для всех подписок")
    w.add_argument("value", nargs="?")
    w.add_argument("--os")
    w.add_argument("--os-version")
    w.add_argument("--model")
    sub.add_parser("requests", help="запросы программ на доступ")
    for cmd in ("approve", "deny"):
        sub.add_parser(cmd).add_argument("name")
    r = sub.add_parser("remove")
    r.add_argument("name")
    t = sub.add_parser("tg", help="пульт управления в Telegram")
    t.add_argument("token", nargs="?")
    t.add_argument("--admin", type=int, action="append", help="id администратора (можно несколько)")
    t.add_argument("--via", help="профиль для выхода в Telegram (пусто: напрямую)")
    t.add_argument("--off", action="store_true", help="отключить пульт")
    args = ap.parse_args()
    if args.cmd == "install":
        install()
    elif args.cmd == "install-xray":
        install_xray()
    elif args.cmd == "run":
        run()
    elif args.cmd == "add":
        out = cli_call("PUT", f"/profiles/{args.name}", {**({"url": args.url} if args.url else {}),
                                                         **({"sub": args.sub} if args.sub else {}),
                                                         **({"port": args.port} if args.port else {})})
        if out.get("pending"):                           # команду даёт админ: запрос одобряется сразу
            cli_call("POST", f"/requests/{args.name}/approve")
    elif args.cmd == "list":
        cli_call("GET", "/status")
    elif args.cmd == "sub":
        if args.action == "list":
            cli_call("GET", "/subs")
        elif not args.name:
            sys.exit("нужно имя подписки")
        elif args.action == "add":
            dev = {k: v for k, v in (("x-device-os", args.os), ("x-ver-os", args.os_version),
                                     ("x-device-model", args.model)) if v}
            cli_call("PUT", f"/subs/{args.name}", {**({"url": args.url} if args.url else {}),
                                                   **({"hwid": args.hwid} if args.hwid else {}),
                                                   **({"device": dev} if dev else {})})
        elif args.action == "refresh":
            cli_call("POST", f"/subs/{args.name}/refresh")
        else:
            cli_call("DELETE", f"/subs/{args.name}")
    elif args.cmd == "hwid":
        dev = {k: v for k, v in (("x-device-os", args.os), ("x-ver-os", args.os_version),
                                 ("x-device-model", args.model)) if v}
        body = {**({"hwid": "" if args.value == "-" else args.value} if args.value is not None else {}),
                **({"device": dev} if dev else {})}
        cli_call("PUT" if body else "GET", "/hwid", body or None)
    elif args.cmd == "requests":
        cli_call("GET", "/requests")
    elif args.cmd in ("approve", "deny"):
        cli_call("POST", f"/requests/{args.name}/{args.cmd}")
    elif args.cmd == "tg":
        body = {**({"token": args.token} if args.token else {}), **({"admins": args.admin} if args.admin else {}),
                **({"via": args.via} if args.via is not None else {})}
        if args.off:
            cli_call("DELETE", "/tg")
        else:
            cli_call("PUT" if body else "GET", "/tg", body or None)
    else:
        cli_call("DELETE", f"/profiles/{args.name}")


if __name__ == "__main__":
    main()
