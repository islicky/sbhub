"""Системные функции пульта sbhub: службы supervisor, состояние сервера, хвосты логов. Только чтение /proc, supervisorctl и ps
со списком аргументов (без оболочки); управлять можно только службами из «supervisorctl status» и только start/stop/restart."""
import ast
import os
import shlex
import shutil
import signal
import subprocess
import tempfile
import time

ACTIONS = ("start", "stop", "restart")
SUP = os.environ.get("SBHUB_SUPERVISORCTL") or "supervisorctl"
EXPECTED = set()                 # службы, остановленные из пульта намеренно (автопроверка о них молчит)
QUIET = {}                       # служба -> до какого времени перезапуск считается намеренным
HOME = os.path.dirname(os.path.abspath(__file__))              # отсюда начинает консоль
SHELL_TIMEOUT = int(os.environ.get("SBHUB_SHELL_TIMEOUT") or 60)
UPDATE_WATCH = int(os.environ.get("SBHUB_UPDATE_WATCH") or 30)     # сколько секунд служба должна проработать после обновления


def _run(args, timeout=60):
    try:
        r = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=timeout)
    except FileNotFoundError:
        return 127, f"{args[0]} не найден"
    except subprocess.TimeoutExpired:
        return 124, "таймаут"
    return r.returncode, (r.stdout + r.stderr).strip()


_svc = [0.0, []]                 # кэш services(): время и строки (меню не ждёт supervisorctl при каждом нажатии)


def services():
    """-> [(имя, состояние, пояснение)] из supervisorctl status; [] если supervisor недоступен."""
    if time.time() - _svc[0] < 5:
        return list(_svc[1])
    rc, out = _run([SUP, "status"], 20)
    rows = []
    for line in out.splitlines():
        p = line.split(None, 2)
        if len(p) >= 2 and p[1].isupper():
            rows.append((p[0], p[1], p[2] if len(p) > 2 else ""))
    _svc[0], _svc[1] = (time.time() if rows else 0.0), rows
    return rows


def action(name, act):
    """start/stop/restart службы из списка supervisor. -> (успех, вывод)."""
    if act not in ACTIONS or name not in [s[0] for s in services()]:
        return False, "нет такой службы или действия"
    import gitops                                       # здесь, а не вверху: gitops сам импортирует sysctl
    if act == "restart" and name in gitops.self_services():
        # Перезапуск самого себя: обычный дочерний supervisorctl гибнет на stop и до start не доходит.
        # Отдельная сессия и вывод в никуда позволяют ему пережить нас и запустить службу заново.
        subprocess.Popen([SUP, act, name], start_new_session=True, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True, "перезапуск запущен"
    rc, out = _run([SUP, act, name], 90)
    _svc[0] = 0.0                                       # состояние изменилось: кэш недействителен
    if rc == 0:
        EXPECTED.add(name) if act == "stop" else EXPECTED.discard(name)
        QUIET[name] = time.time() + 120
    return rc == 0, out


def service_tail(name, stream="stdout", size=3500):
    if name not in [s[0] for s in services()]:
        return "нет такой службы"
    out = _run([SUP, "tail", f"-{size}", name, stream], 20)[1]
    if out.startswith("Undecodable: b"):        # хвост отрезан посреди буквы: supervisorctl печатает байты
        try:
            out = ast.literal_eval(out[len("Undecodable: "):]).decode("utf-8", "replace")
        except (ValueError, SyntaxError, AttributeError):
            pass
    return out


def shell(cmd, cwd=None):
    """Команда из консоли пульта. -> (код возврата или None при таймауте, вывод, новая текущая папка)."""
    cwd = cwd if cwd and os.path.isdir(cwd) else HOME
    with tempfile.TemporaryFile() as out, tempfile.NamedTemporaryFile() as pwd:
        script = f"trap 'pwd > {shlex.quote(pwd.name)}' EXIT\n{cmd}"
        # своя сессия и вывод в файл: по таймауту гасится вся группа, а restart самого sbhub не обрывается
        p = subprocess.Popen([shutil.which("bash") or "sh", "-c", script], cwd=cwd, stdin=subprocess.DEVNULL,
                             stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            rc = p.wait(SHELL_TIMEOUT)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            rc = None
        out.seek(max(0, out.seek(0, 2) - 1_000_000))
        text = out.read().decode("utf-8", "replace")
        with open(pwd.name, errors="replace") as f:
            cwd = f.read().strip() or cwd
    return rc, text, cwd


def file_tail(path, size=3500):
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - size))
            return f.read().decode("utf-8", "replace")
    except OSError as e:
        return f"{path}: {e.strerror}"


def _meminfo():
    m = {}
    try:
        for line in open("/proc/meminfo"):
            k, v = line.split(":", 1)
            m[k] = int(v.split()[0]) // 1024
    except (OSError, ValueError):
        pass
    return m


def metrics():
    """Числа для автопроверки: mem и disk (процент занятого), bat (процент, состояние) — что удалось узнать."""
    out, m = {}, _meminfo()
    if m.get("MemTotal"):
        out["mem"] = round(100 * (m["MemTotal"] - m.get("MemAvailable", m.get("MemFree", 0))) / m["MemTotal"])
    try:
        d = shutil.disk_usage("/sdcard" if os.path.isdir("/sdcard") else "/")
        out["disk"] = round(100 * d.used / d.total)
    except OSError:
        pass
    try:
        for p in sorted(os.listdir("/sys/class/power_supply")):
            cap = open(f"/sys/class/power_supply/{p}/capacity").read().strip()
            out["bat"] = (int(cap), open(f"/sys/class/power_supply/{p}/status").read().strip())
            break
    except (OSError, ValueError):
        pass
    return out


def info():
    """Текст о сервере: аптайм, нагрузка, память, диск, батарея, самые тяжёлые процессы."""
    rows = []
    try:
        up = int(float(open("/proc/uptime").read().split()[0]))
        rows.append(f"Аптайм: {up // 86400} д {up % 86400 // 3600} ч {up % 3600 // 60} мин")
    except (OSError, ValueError):
        pass
    try:
        rows.append(f"Нагрузка (1/5/15 мин): {' '.join(open('/proc/loadavg').read().split()[:3])}, ядер: {os.cpu_count()}")
    except OSError:
        pass
    m = _meminfo()
    if m.get("MemTotal"):
        used = m["MemTotal"] - m.get("MemAvailable", m.get("MemFree", 0))
        rows.append(f"Память: {used} из {m['MemTotal']} МБ")
        if m.get("SwapTotal"):
            rows.append(f"Swap: {m['SwapTotal'] - m.get('SwapFree', 0)} из {m['SwapTotal']} МБ")
    for path in ("/", "/sdcard"):
        try:
            d = shutil.disk_usage(path)
            rows.append(f"Диск {path}: занято {d.used // 2**30} из {d.total // 2**30} ГБ")
        except OSError:
            pass
    try:
        for p in sorted(os.listdir("/sys/class/power_supply")):
            cap = open(f"/sys/class/power_supply/{p}/capacity").read().strip()
            st = open(f"/sys/class/power_supply/{p}/status").read().strip()
            rows.append(f"Батарея {p}: {cap}% ({st})")
    except OSError:
        pass
    rc, out = _run(["ps", "-eo", "pid,pcpu,pmem,comm", "--sort=-pmem"], 10)
    if rc == 0:
        rows.append("\nТяжёлые процессы (pid, cpu%, mem%, имя):\n" + "\n".join(out.splitlines()[1:6]))
    rows.append(f"\nВремя сервера: {time.strftime('%d.%m %H:%M:%S')}")
    return "\n".join(rows)
