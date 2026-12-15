"""Автопроверка и уведомления sbhub: раз в минуту проверяет службы supervisor, sing-box, профили прокси и ресурсы сервера,
о проблемах и восстановлении пишет админам пульта в Telegram. Повторное оповещение о той же проблеме не чаще раза в
SBHUB_NOTIFY_COOLDOWN секунд, о проблеме сообщается после нескольких проверок подряд (защита от коротких сбоев)."""
import html
import logging
import os
import re
import threading
import time

import sysctl
import tgbot

log = logging.getLogger("sbhub")


def _int(name, default):
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


INTERVAL = _int("SBHUB_MONITOR_INTERVAL", 60)          # период проверки, с
COOLDOWN = _int("SBHUB_NOTIFY_COOLDOWN", 1800)         # повтор оповещения о той же проблеме, с
AFTER = _int("SBHUB_NOTIFY_AFTER", 2)                  # сколько проверок подряд проблема должна держаться
MEM_PCT, DISK_PCT, BAT_PCT = _int("SBHUB_ALERT_MEM", 90), _int("SBHUB_ALERT_DISK", 90), _int("SBHUB_ALERT_BATTERY", 15)
IGNORE = {x.strip() for x in os.environ.get("SBHUB_IGNORE", "").split(",") if x.strip()}      # службы без оповещений
BAD = {"FATAL", "BACKOFF", "EXITED", "UNKNOWN"}

FAILS = max(1, _int("SBHUB_PROFILE_FAILS", 3))         # плановых проверок профиля подряд без сервера до статуса «сбой»

pstate = {}                    # профиль -> результат плановой проверки (False только после FAILS неудач подряд)
_pid, _streak, _sent, _bad, _pfail = {}, {}, {}, {}, {}
e = html.escape


def record(n, ok):
    """Результат плановой проверки профиля (hub.maintenance). None: проверка не проводилась (идёт подбор), статус не меняется.
    Один сбой не считается проблемой: раз в 2 минуты случайный таймаут проверочного адреса не должен будить админа, а бот при
    этом работает. Статус «нет сервера» ставится только после FAILS неудач подряд."""
    if ok is None:
        return
    if ok:
        _pfail[n], pstate[n] = 0, True
        return
    _pfail[n] = _pfail.get(n, 0) + 1
    if _pfail[n] >= FAILS:
        pstate[n] = False


def check(h):
    """-> (проблемы {ключ: текст}, события [текст], строки отчёта). Ничего не отправляет."""
    probs, events, report = {}, [], []
    svcs = sysctl.services()
    for n, st, rest in svcs:
        if n in IGNORE:
            continue
        m = re.search(r"pid (\d+)", rest)
        pid = int(m[1]) if m else None
        if st in BAD or (st == "STOPPED" and n not in sysctl.EXPECTED):
            probs[f"svc:{n}"] = f"Служба {e(n)}: {e(st)} {e(rest)}".strip()
        if pid and _pid.get(n) and _pid[n] != pid and st == "RUNNING" and time.time() > sysctl.QUIET.get(n, 0):
            events.append(f"🔄 Служба {e(n)} перезапустилась (pid {_pid[n]} → {pid}), вероятно упала")
        if pid:
            _pid[n] = pid
        report.append(f"{'✅' if st == 'RUNNING' else '⚠️'} {n}: {st}")
    if not svcs:
        report.append("➖ supervisor недоступен")
    if h.cfg["profiles"]:
        if not h.alive():
            probs["sb"] = "sing-box не запущен"
        report.append(f"{'✅' if h.alive() else '⚠️'} sing-box")
    for n in sorted(h.cfg["profiles"]):
        ok = pstate.get(n)
        if ok is False:
            probs[f"px:{n}"] = f"Профиль {e(n)}: нет рабочего сервера"
        report.append(f"{'⚠️' if ok is False else '✅'} профиль {n}: {h.info(n)['server'] or 'сервер не выбран'}")
    mt = sysctl.metrics()
    for key, label, limit in (("mem", "память", MEM_PCT), ("disk", "диск", DISK_PCT)):
        v = mt.get(key)
        if v is None:
            continue
        if v >= limit:
            probs[key] = f"Мало ресурсов: {label} занято {v}% (порог {limit}%)"
        report.append(f"{'⚠️' if v >= limit else '✅'} {label}: {v}%")
    bat = mt.get("bat")
    if bat:
        low = bat[0] <= BAT_PCT and bat[1].lower() != "charging"
        if low:
            probs["bat"] = f"Батарея {bat[0]}% ({e(bat[1])}), порог {BAT_PCT}%"
        report.append(f"{'⚠️' if low else '✅'} батарея: {bat[0]}% ({bat[1]})")
    return probs, events, report


def tick(h):
    probs, events, _ = check(h)
    now, msgs = time.time(), []
    for k in list(_streak):
        if k not in probs:
            _streak.pop(k)
    for k, text in list(probs.items()):
        _streak[k] = _streak.get(k, 0) + 1
        if _streak[k] < AFTER:
            continue
        if k.startswith("px:") and k not in _bad and h.healthy(k[3:]):
            # последняя проверка перед оповещением: профиль на деле работает, значит сбой был ложным
            pstate[k[3:]], _pfail[k[3:]] = True, 0
            probs.pop(k)
            _streak.pop(k, None)
            continue
        if k not in _bad or now - _sent.get(k, 0) > COOLDOWN:
            msgs.append(f"⚠️ {text}")
            _sent[k] = now
        _bad[k] = text
    for k in [k for k in _bad if k not in probs]:
        msgs.append(f"✅ Восстановилось: {_bad.pop(k)}")
    msgs += events
    if msgs:
        tgbot.notify(h, "\n".join(msgs))


def run(h):
    """Фоновый поток демона."""
    time.sleep(20)                                       # дать sing-box и профилям подняться
    for _ in range(6):                                   # прокси может подняться не сразу
        c = tgbot.effective(h)
        if not (c.get("token") and c.get("admins")) or tgbot.notify(h, "🟢 sbhub запущен"):
            break
        time.sleep(20)
    while True:
        try:
            tick(h)
        except Exception:  # noqa: BLE001
            log.exception("автопроверка не удалась")
        time.sleep(INTERVAL)
