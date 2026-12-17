"""Транспорт xhttp есть только в Xray. Такие серверы держит один процесс xray (свой локальный socks на каждый сервер), а
sing-box ходит в них как в обычный socks, поэтому подбор и замеры работают без изменений."""
import json
import logging
import os
import signal
import socket
import subprocess
import time
from pathlib import Path

log = logging.getLogger("sbhub")
ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
BIN = ROOT / "bin" / "xray"
CONF, LOGF = DATA / "xray.json", DATA / "xray.log"
BASE = int(os.environ.get("SBHUB_XRAY_PORT") or 23000)
ports = {}                 # ключ сервера -> локальный порт
valid = {}                 # ключ сервера -> принял ли его xray
items = {}                 # ключ сервера -> outbound, который должен работать сейчас
proc = None
applied = [None]


def _key(o):
    return json.dumps(o, sort_keys=True)


def _write(path, obs):
    """obs: [(порт, outbound Xray)]."""
    conf = {"log": {"loglevel": "warning"},
            "inbounds": [{"tag": f"i{p}", "listen": "127.0.0.1", "port": p, "protocol": "socks",
                          "settings": {"udp": True}} for p, _ in obs],
            "outbounds": [{**ob, "tag": f"o{p}"} for p, ob in obs],
            "routing": {"rules": [{"type": "field", "inboundTag": [f"i{p}"], "outboundTag": f"o{p}"} for p, _ in obs]}}
    DATA.mkdir(exist_ok=True)
    path.write_text(json.dumps(conf, ensure_ascii=False), encoding="utf-8")
    os.chmod(path, 0o600)                      # в файле ключи серверов


def usable(o):
    """Обычный сервер годится всегда, xhttp только если есть xray и он принял настройки (один плохой не ломает остальные)."""
    if o.get("type") != "xray":
        return True
    if not BIN.exists():
        if None not in valid:
            valid[None] = False
            log.warning("есть серверы xhttp, но нет xray: запусти python hub.py install-xray")
        return False
    k = _key(o)
    if k not in valid:
        tmp = DATA / "xray-test.json"
        _write(tmp, [(BASE, o["xray"])])
        r = subprocess.run([str(BIN), "run", "-test", "-c", str(tmp)], capture_output=True, text=True, timeout=60)
        valid[k] = r.returncode == 0
        if r.returncode:
            log.warning("xray отклонил сервер %s: %s", o.get("server"), (r.stdout + r.stderr).strip()[-200:])
        tmp.unlink()
    return valid[k]


def local(o):
    """Что подставить в конфиг sing-box вместо сервера xhttp."""
    if o.get("type") != "xray":
        return o
    k = _key(o)
    if k not in ports:
        used = set(ports.values())
        for p in range(BASE, BASE + 2000):
            if p not in used:
                with socket.socket() as s:
                    if s.connect_ex(("127.0.0.1", p)) != 0:
                        ports[k] = p
                        break
    return {"type": "socks", "server": "127.0.0.1", "server_port": ports[k], "version": "5"}


def alive():
    return proc is not None and proc.poll() is None


def kill_orphans():
    mine = str(CONF).encode()
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            cmd = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
            if cmd[0].endswith(b"xray") and mine in cmd:
                os.kill(int(pid), signal.SIGKILL)
        except OSError:
            pass


def stop():
    global proc
    if alive():
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
    proc = None


def revive():
    """Запускает xray, если он нужен и не работает. -> True, если пришлось запускать."""
    global proc
    if not items or alive():
        return False
    _write(CONF, [(ports[k], o["xray"]) for k, o in items.items()])
    with open(LOGF, "ab") as f:
        proc = subprocess.Popen([str(BIN), "run", "-c", str(CONF)], stdout=f, stderr=subprocess.STDOUT)
    first = ports[next(iter(items))]
    for _ in range(50):
        time.sleep(0.2)
        if proc.poll() is not None:
            log.error("xray не запустился, смотри %s", LOGF)
            break
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", first)) == 0:
                break
    return True


def run(outbounds):
    """Приводит xray в соответствие с набором серверов (после local для каждого)."""
    new = {_key(o): o for o in outbounds if o.get("type") == "xray"}
    if set(new) != applied[0]:
        stop()
        items.clear()
        items.update(new)
        for k in [k for k in ports if k not in new]:
            ports.pop(k)
        applied[0] = set(new)
    revive()
