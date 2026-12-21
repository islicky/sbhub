"""Обновление самого sbhub: запуск сторожа (watchdog.py) и отчёт об откате после старта."""
import html
import logging
import subprocess
import sys
import time
from pathlib import Path

import gitops
import sysctl

log = logging.getLogger("sbhub")
ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
REPORT = DATA / "update-fail.txt"
SOURCE = (ROOT / "watchdog.py").read_text(encoding="utf-8")     # читается при старте, то есть до git pull


def restart(h, repo, old, service):
    """Перезапускает службу с самим sbhub под присмотром сторожа. Своя сессия: переживает остановку sbhub."""
    DATA.mkdir(exist_ok=True)
    args = [repo, old, service, sysctl.SUP, gitops.GIT, str(sysctl.UPDATE_WATCH), f"http://127.0.0.1:{h.API_PORT}",
            str(REPORT)]
    subprocess.Popen([sys.executable, "-c", SOURCE, *args], cwd=str(DATA), start_new_session=True,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def report(h):
    """Поток после старта: если сторож откатил обновление, сообщить админам (ждёт, пока поднимется выход в Telegram)."""
    import tgbot
    if not REPORT.exists():
        return
    text = REPORT.read_text(encoding="utf-8", errors="replace")
    msg = (f"↩️ Обновление sbhub не взлетело, выполнен откат.\n<pre>{html.escape(text[:500])}\n…\n"
           f"{html.escape(text[-1500:])}</pre>\nПолный отчёт: <code>{html.escape(str(REPORT.with_suffix('.sent.txt')))}</code>")
    for _ in range(20):
        time.sleep(15)
        if tgbot.notify(h, msg):
            REPORT.replace(REPORT.with_suffix(".sent.txt"))
            return
    log.warning("отчёт об откате не отправлен, лежит в %s", REPORT)
