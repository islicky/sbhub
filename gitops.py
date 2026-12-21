"""Обновление ботов из git для пульта sbhub. Пути к ботам берутся у supervisor: рабочая папка запущенной службы (/proc/PID/cwd,
включая дочерние процессы), а для остановленных директория и скрипт из конфига supervisor (directory=, command=). От найденной
папки вверх ищется корень git-репозитория. Git запускается только со списком аргументов (без оболочки), только из фиксированного
набора подкоманд и только в найденных репозиториях. Логин и токен передаются через GIT_ASKPASS и переменные окружения процесса:
в адрес remote, в аргументы и в логи они не попадают, из вывода git вырезаются."""
import configparser
import glob
import hashlib
import os
import re
import stat
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import sysctl

GIT = os.environ.get("SBHUB_GIT") or "git"
ASKPASS = Path(__file__).resolve().parent / "data" / "git-askpass.sh"
CONF_DEFAULT = ["/etc/supervisor/supervisord.conf", "/etc/supervisord.conf", "/etc/supervisor/conf.d/*",
                "/etc/supervisor.d/*", "/etc/supervisor/supervisord.d/*"]
URL_AUTH = re.compile(r"(https?://)[^/\s@]+@")                   # https://user:token@host -> https://***@host
_cache = [0.0, []]


# ───────── поиск репозиториев ─────────
def _supervisord_conf():
    """Конфиги supervisor: SBHUB_SUPERVISOR_CONF (через запятую), стандартные места, ключ -c у запущенного supervisord."""
    files = [x.strip() for x in os.environ.get("SBHUB_SUPERVISOR_CONF", "").split(",") if x.strip()]
    try:
        for p in glob.glob("/proc/[0-9]*/cmdline"):
            args = Path(p).read_bytes().split(b"\0")
            if args and b"supervisord" in args[0] + (args[1] if len(args) > 1 else b""):
                for i, a in enumerate(args):
                    if a in (b"-c", b"--configuration") and i + 1 < len(args):
                        files.append(args[i + 1].decode())
                    elif a.startswith(b"--configuration="):
                        files.append(a.split(b"=", 1)[1].decode())
    except OSError:
        pass
    files += CONF_DEFAULT
    out = []
    for pat in files:
        out += sorted(glob.glob(pat))
    return out


def program_dirs():
    """-> {служба: {папки}} из конфигов supervisor (directory=, а также .py и папки из command=). Включения [include] читаются."""
    res, seen, queue = {}, set(), _supervisord_conf()
    while queue:
        path = queue.pop(0)
        if path in seen or not os.path.isfile(path):
            continue
        seen.add(path)
        cp = configparser.RawConfigParser(strict=False, interpolation=None)
        try:
            cp.read(path, encoding="utf-8")
        except (configparser.Error, OSError, UnicodeDecodeError):
            continue
        if cp.has_option("include", "files"):
            for pat in cp.get("include", "files").split():
                queue += sorted(glob.glob(pat if os.path.isabs(pat) else os.path.join(os.path.dirname(path), pat)))
        for sec in cp.sections():
            if not sec.startswith("program:"):
                continue
            name = sec.split(":", 1)[1]
            fix = lambda s: s.replace("%(program_name)s", name).strip()
            base = fix(cp.get(sec, "directory", fallback=""))
            found = res.setdefault(name, set())
            if base and os.path.isdir(base):
                found.add(base)
            for tok in fix(cp.get(sec, "command", fallback="")).split():
                tok = tok.strip("\"'")
                p = tok if os.path.isabs(tok) else os.path.join(base, tok) if base else ""
                if p and tok.endswith(".py") and os.path.isfile(p):
                    found.add(os.path.dirname(p))
    return res


def _children(pid):
    """pid и все его потомки (служба может запускать бота через оболочку)."""
    ppid = {}
    for p in glob.glob("/proc/[0-9]*/stat"):
        try:
            s = Path(p).read_text()
            ppid[int(p.split("/")[2])] = int(s[s.rindex(")") + 2:].split()[1])
        except (OSError, ValueError, IndexError):
            continue
    out, todo = [], [pid]
    while todo and len(out) < 50:
        cur = todo.pop()
        out.append(cur)
        todo += [c for c, pp in ppid.items() if pp == cur and c not in out]
    return out


def proc_dirs(pid):
    """Рабочие папки процесса службы и его потомков."""
    res = set()
    for p in _children(pid):
        try:
            d = os.path.realpath(f"/proc/{p}/cwd")
        except OSError:
            continue
        if d not in ("/", "") and os.path.isdir(d):
            res.add(d)
    return res


def root_of(path):
    """Корень git-репозитория, в котором лежит папка (поиск вверх по .git), или None."""
    p = Path(path)
    for d in [p, *p.parents]:
        if len(d.parts) < 2:
            break
        if (d / ".git").exists():
            return str(d)
    return None


def repos(force=False):
    """-> [{id, path, name, services [имена]}] — репозитории ботов, найденные по службам supervisor (кэш на 30 с)."""
    if not force and time.time() - _cache[0] < 30 and _cache[1]:
        return list(_cache[1])
    cfgd, by = program_dirs(), {}
    for name, st, rest in sysctl.services():
        dirs = set(cfgd.get(name, ()))
        m = re.search(r"pid (\d+)", rest)
        if m:
            dirs |= proc_dirs(int(m[1]))
        for d in dirs:
            r = root_of(d)
            if r:
                by.setdefault(r, set()).add(name)
    same = {}                                   # одна папка бывает видна под двумя путями (/sdcard и /root/sdcard)
    for p, s in by.items():
        try:
            st = os.stat(p)
        except OSError:
            continue
        path, names = same.get((st.st_dev, st.st_ino), (p, set()))
        same[st.st_dev, st.st_ino] = (min(path, p, key=len), names | s)
    rows = [{"id": hashlib.sha1(p.encode()).hexdigest()[:8], "path": p, "name": os.path.basename(p) or p,
             "services": sorted(s)} for p, s in sorted(same.values())]
    _cache[0], _cache[1] = time.time(), rows
    return list(rows)


def find(rid):
    """Репозиторий по короткому id (из callback_data) или None."""
    return next((r for r in repos() if r["id"] == rid), None)


# ───────── git ─────────
def scrub(text, secrets=()):
    """Убирает из вывода git токен, логин и логины в адресах https://user:token@host."""
    text = URL_AUTH.sub(r"\1***@", str(text))
    for s in secrets:
        if s and len(s) > 2:
            text = text.replace(s, "***")
    return text


def _askpass():
    """Скрипт для GIT_ASKPASS: на вопрос про логин печатает SBHUB_GIT_USER, на остальные (пароль) SBHUB_GIT_TOKEN."""
    if not ASKPASS.exists():
        ASKPASS.parent.mkdir(exist_ok=True)
        ASKPASS.write_text('#!/bin/sh\ncase "$1" in\n  Username*|username*) printf "%s" "$SBHUB_GIT_USER" ;;\n'
                           '  *) printf "%s" "$SBHUB_GIT_TOKEN" ;;\nesac\n')
        ASKPASS.chmod(ASKPASS.stat().st_mode | stat.S_IXUSR)
    return str(ASKPASS)


ALLOWED = {"rev-parse", "remote", "status", "log", "fetch", "pull", "diff", "reset"}


def run(repo, auth, *args, timeout=180):
    """git в репозитории из repos(). auth: (логин, токен) или None. -> (код, вывод без секретов)."""
    if args[0] not in ALLOWED or repo not in [r["path"] for r in repos()]:
        return 1, "недопустимая команда или репозиторий"
    cmd = [GIT, "--no-pager", "-c", f"safe.directory={repo}"]
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_PAGER="cat")
    if auth and auth[0] and auth[1]:
        cmd += ["-c", "credential.helper="]                 # введённые в пульте данные важнее сохранённых в git
        env.update(GIT_ASKPASS=_askpass(), SBHUB_GIT_USER=auth[0], SBHUB_GIT_TOKEN=auth[1])
    try:
        r = subprocess.run([*cmd, "-C", repo, *args], capture_output=True, text=True, timeout=timeout, env=env)
    except FileNotFoundError:
        return 127, f"{GIT} не найден (apt install git или SBHUB_GIT)"
    except subprocess.TimeoutExpired:
        return 124, "таймаут: git не ответил"
    return r.returncode, scrub((r.stdout + r.stderr).strip(), auth or ())


def info(repo, auth=None):
    """Состояние репозитория для карточки: ветка, адрес (без секретов), последний коммит, ahead/behind, изменённые файлы."""
    cmds = (("status", "-sb"), ("rev-parse", "--abbrev-ref", "HEAD"), ("remote", "get-url", "origin"),
            ("log", "-1", "--format=%h %s (%cr)"))
    with ThreadPoolExecutor(len(cmds)) as ex:               # по очереди на /sdcard это заметно медленно
        st, branch, remote, last = ex.map(lambda a: run(repo, auth, *a, timeout=20)[1], cmds)
    st = st.splitlines()
    return {"branch": branch, "remote": remote, "last": last, "track": st[0][3:] if st else "",
            "dirty": [x for x in st[1:] if x.strip()]}


def check(repo, auth=None):
    """git fetch и список новых коммитов. -> (успех, вывод)."""
    rc, out = run(repo, auth, "fetch", "--prune")
    if rc:
        return False, out
    rc2, new = run(repo, auth, "log", "--oneline", "-n", "15", "HEAD..@{u}")
    return True, (out + "\n" if out else "") + (new if rc2 == 0 and new else "Новых коммитов нет" if rc2 == 0 else new)


def pull(repo, auth=None):
    """git pull --ff-only (без слияний: при расхождении или локальных правках git откажет и скажет почему). -> (успех, вывод)."""
    rc, out = run(repo, auth, "pull", "--ff-only")
    return rc == 0, out or "(git ничего не ответил)"


def head(repo):
    """Полный хеш текущего коммита или пустая строка."""
    rc, out = run(repo, None, "rev-parse", "HEAD", timeout=20)
    return out if rc == 0 else ""


def rollback(repo, commit):
    """Возврат на коммит. --keep сохраняет локальные правки, а при конфликте с ними отказывает. -> (успех, вывод)."""
    rc, out = run(repo, None, "reset", "--keep", commit)
    return rc == 0, out

def self_services():
    """Службы supervisor, внутри которых работает сам sbhub (их перезапуск обрывает пульт, делается последним)."""
    me, res = os.getpid(), []
    for name, st, rest in sysctl.services():
        m = re.search(r"pid (\d+)", rest)
        if m and me in _children(int(m[1])):
            res.append(name)
    return res


AUTH_FAIL = re.compile(r"authentication failed|could not read (username|password)|terminal prompts disabled|"
                       r"invalid username|403|401|permission denied|repository not found", re.I)


def needs_auth(out):
    """По выводу git похоже, что не хватает или не подошли логин/токен."""
    return bool(AUTH_FAIL.search(out or ""))
