"""Wi-Fi телефона из Debian: команды Termux:API по SSH в Termux (SBHUB_WIFI_SSH=127.0.0.1:8022, пусто — выключено)."""
import json
import logging
import os
import subprocess

log = logging.getLogger("sbhub")
SSH = os.environ.get("SBHUB_WIFI_SSH", "")
AFTER = int(os.environ.get("SBHUB_WIFI_AFTER") or 300)     # через сколько секунд без сети переподключать (0: не трогать)


def _run(cmd):
    """-> вывод команды в Termux или None при сбое."""
    host, _, port = SSH.partition(":")
    try:
        r = subprocess.run(["ssh", "-p", port or "8022", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host, cmd],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=40)
    except (OSError, subprocess.TimeoutExpired) as e:
        log.warning("Wi-Fi: ssh не выполнился: %s", type(e).__name__)
        return None
    if r.returncode:
        log.warning("Wi-Fi: ssh, код %d: %s", r.returncode, r.stderr.strip()[-200:])
        return None
    return r.stdout


def state():
    try:
        d = json.loads(_run("timeout 15 termux-wifi-connectioninfo"))
        return f"{d.get('supplicant_state')}, сигнал {d.get('rssi')} dBm, ip {d.get('ip')}"
    except (TypeError, ValueError, AttributeError):
        return "состояние неизвестно"


def reconnect():
    """Выключает и включает Wi-Fi. Команда идёт в фоне Termux: обрыв SSH не оставит Wi-Fi выключенным."""
    return _run('nohup sh -c "timeout 15 termux-wifi-enable false; sleep 8; timeout 15 termux-wifi-enable true" '
                ">/dev/null 2>&1 &") is not None
