"""Сторож обновления самого sbhub: перезапускает службу, а если она не встала, возвращает прежний коммит. Запускается
отдельным процессом из текста, прочитанного ДО git pull (selfupdate.py). Только стандартная библиотека и никаких модулей
sbhub: новая версия может быть сломана.
Аргументы: репозиторий, прежний коммит, служба, supervisorctl, git, секунды наблюдения, адрес API, файл отчёта."""
import re
import subprocess
import sys
import time
import urllib.request

repo, old, service, sup, git, watch, api, report = sys.argv[1:9]


def run(*args):
    try:
        r = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=120)
        return (r.stdout + r.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"{type(e).__name__}: {e}"


def answers():
    try:
        urllib.request.build_opener(urllib.request.ProxyHandler({})).open(api + "/status", timeout=5).close()
        return True
    except OSError:
        return False


def healthy():
    """Служба всё время наблюдения не меняет pid, а в конце она RUNNING и API отвечает."""
    pids, end = set(), time.time() + int(watch)
    while True:
        time.sleep(3)
        st = run(sup, "status", service)
        pids.update(re.findall(r"RUNNING\s+pid (\d+)", st))
        if len(pids) > 1 or re.search(r"\b(BACKOFF|FATAL|EXITED)\b", st):
            return False
        if time.time() >= end:
            return " RUNNING " in st and answers()


run(sup, "restart", service)
if not healthy():
    g = (git, "--no-pager", "-c", f"safe.directory={repo}", "-C", repo)
    parts = ["sbhub не встал после обновления.", f"Прежний коммит: {old[:7]}",
             "== коммиты ==", run(*g, "log", "--oneline", f"{old}..HEAD"),
             "== статус ==", run(sup, "status", service),
             "== stderr ==", run(sup, "tail", "-20000", service, "stderr"),
             "== stdout ==", run(sup, "tail", "-20000", service, "stdout")]
    result = run(*g, "reset", "--keep", old)
    parts[1:1] = [f"git reset --keep: {result}"]
    text = re.sub(r"\d{8,}:[\w-]{30,}", "***", "\n".join(parts))
    text = re.sub(r"(https?://)[^/\s@]+@", r"\1***@", text)
    with open(report, "w", encoding="utf-8") as f:       # до перезапуска: прежняя версия прочтёт его при старте
        f.write(text)
    run(sup, "restart", service)
