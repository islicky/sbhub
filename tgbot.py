"""Пульт управления sbhub в Telegram: меню на inline-кнопках (прокси-профили и подписки, службы supervisor, состояние сервера,
логи). Long polling через requests, без сторонних библиотек. Токен, админы (id) и профиль для выхода в Telegram (via) лежат
в data/hub.json, настраиваются командой python hub.py tg или API PUT /tg и применяются на лету. Бот отвечает только админам."""
import html
import logging
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import requests

import gitops
import selfupdate
import sysctl

log = logging.getLogger("sbhub")
PAGE = 8
URL_RE = re.compile(r"https?://\S+")
COMMANDS = [("menu", "главное меню"), ("sub", "добавить подписку: /sub ИМЯ ССЫЛКА"),
            ("add", "добавить профиль: /add ИМЯ ПОДПИСКА [ПОРТ]"), ("hwid", "общий HWID: /hwid ЗНАЧЕНИЕ"),
            ("sh", "консоль сервера: /sh КОМАНДА"), ("git", "обновление ботов из git"), ("gitauth", "логин и токен git: /gitauth ЛОГИН ТОКЕН"), ("help", "справка")]
HELP = ("Пульт sbhub. /menu — главное меню. /sub ИМЯ ССЫЛКА [hwid=… os=… osVersion=… model=…] — добавить или обновить "
        "подписку, /add ИМЯ ПОДПИСКА [ПОРТ] — добавить профиль (сообщение со ссылкой удаляется). Подписки хранятся только "
        "здесь; программы просят доступ по имени подписки, запросы приходят сюда кнопками «Одобрить» и «Отклонить». "
        "Остальное кнопками: серверы, службы supervisor, состояние сервера, логи.")


def clean(text, token=None):
    """Убирает токен бота из текста (ошибки requests содержат адрес запроса с токеном)."""
    text = str(text)
    if token:
        text = text.replace(token, "***")
    return re.sub(r"bot\d+:[\w-]+", "bot***", text)


class TgError(RuntimeError):
    """Telegram ответил ошибкой (сеть при этом работает)."""


_http = requests.Session()                              # соединения переиспользуются: без нового TLS через VPN на каждое нажатие
_http.mount("https://", requests.adapters.HTTPAdapter(pool_connections=4, pool_maxsize=16))


def tg_call(token, method, proxies=None, http_timeout=15, files=None, **params):
    data = None
    for attempt in (1, 2):                              # второй заход: соединение протухло после смены сервера
        try:
            url = f"https://api.telegram.org/bot{token}/{method}"
            r = _http.post(url, data=params, files=files, proxies=proxies, timeout=http_timeout) if files \
                else _http.post(url, json=params, proxies=proxies, timeout=http_timeout)
            data = r.json()
            break
        except (requests.RequestException, ValueError) as e:
            if attempt == 1 and isinstance(e, requests.ConnectionError) and not isinstance(e, requests.Timeout):
                continue
            raise RuntimeError(clean(f"{type(e).__name__}: {e}", token))
    if not data.get("ok"):
        raise TgError(f"Telegram {data.get('error_code')}: {data.get('description')}")
    return data["result"]


SELF = "sbhub"                                          # собственный профиль sbhub для выхода в Telegram
_self_t = [0.0]


def ensure_self(h):
    """Есть подписка, но нет своего профиля: sbhub сам создаёт профиль «sbhub» для Telegram (без одобрения, не чаще раза в
    5 минут) и подбирает ему сервер."""
    if SELF in h.cfg["profiles"] or not h.cfg["subs"] or time.time() - _self_t[0] < 300:
        return
    _self_t[0] = time.time()

    def work():
        try:
            h.register(SELF, {"sub": sorted(h.cfg["subs"])[0], "check": ["https://api.telegram.org/"], "wait": False},
                       approved=True)
            h.failover(SELF, True)
        except Exception as ex:  # noqa: BLE001
            log.warning("tg: свой профиль не создан: %s", clean(ex))

    threading.Thread(target=work, daemon=True).start()


def pick(h, via=None):
    """Профиль для выхода в Telegram: via из настроек, а при пустом или «auto» первый профиль без сбоев. None: sing-box не
    работает или профилей нет, тогда напрямую."""
    if not (via and via != "auto" and via in h.cfg["profiles"]):
        ensure_self(h)
    if not h.alive():
        return None
    import monitor                                      # monitor сам импортирует tgbot
    if via and via != "auto" and via in h.cfg["profiles"]:
        names = [via]
    else:
        names = sorted(h.cfg["profiles"], key=lambda n: (monitor.pstate.get(n) is False, n != SELF))
    return next((n for n in names if n in h.ptags), None)


def via_proxies(h, via):
    """Прокси профиля sbhub для выхода в Telegram (через VPN всегда, если есть работающий профиль) или None (напрямую)."""
    n = pick(h, via)
    return h.proxies_of(n) if n else None


_heal_lock, _heal_t = threading.Lock(), [0.0]


def heal(h, via):
    """Telegram не открылся через выбранный профиль: в фоне перебирает его серверы (не чаще раза в 30 с), пока
    api.telegram.org не откроется. Проверка идёт именно по Telegram, а не по адресам проверки профиля."""
    if time.time() - _heal_t[0] < 30 or not _heal_lock.acquire(blocking=False):
        return
    _heal_t[0] = time.time()

    def work():
        try:
            n = pick(h, via)
            if not n or not h.online():
                return
            tags = list(h.ptags.get(n, []))
            i0 = tags.index(h.cur[n]) + 1 if h.cur.get(n) in tags else 0
            order, tg = tags[i0:] + tags[:i0], ["https://api.telegram.org/"]
            with ThreadPoolExecutor(6) as ex:                # серверы проверяются по 6 сразу, быстрые первыми
                for i in range(0, len(order), 6):
                    chunk = order[i:i + 6]
                    good = sorted((d, t) for d, t in zip(ex.map(lambda t: h.node_delay(n, t, tg), chunk), chunk) if d)
                    for d, tag in good:
                        if not h.select(n, tag):
                            continue
                        try:
                            requests.get(tg[0], proxies=h.proxies_of(n), timeout=8)
                        except requests.RequestException:
                            continue
                        log.info("tg: выход в Telegram через «%s», сервер «%s»", n, h.names.get(tag))
                        return
            log.error("tg: ни один сервер профиля %s не открыл Telegram", n)
        finally:
            _heal_lock.release()

    threading.Thread(target=work, daemon=True).start()


def tg_request(h, token, method, via, http_timeout=15, **params):
    """Вызов Telegram через VPN sbhub (если есть рабочий профиль). Сеть подвела: heal в фоне подбирает сервер, а сейчас одна
    попытка напрямую (VPN мог сломаться, а Telegram открыт). Ошибки-ответы Telegram (TgError) не повторяются."""
    px = via_proxies(h, via)
    try:
        return tg_call(token, method, px, http_timeout, **params)
    except TgError:
        raise
    except RuntimeError:
        heal(h, via)
        if px is None:
            raise
        if method == "getUpdates":
            params["timeout"] = 0
        return tg_call(token, method, None, min(http_timeout, 15), **params)


def check_token(h, token, via=None):
    """-> username бота; RuntimeError, если токен не принят или Telegram недоступен."""
    return tg_request(h, token, "getMe", via).get("username")


def effective(h):
    """Настройки пульта: data/hub.json, поверх них переменные окружения (.env) SBHUB_TG_TOKEN, SBHUB_TG_ADMINS, SBHUB_TG_VIA."""
    c = dict(h.cfg.get("tg") or {})
    env = os.environ
    if env.get("SBHUB_TG_TOKEN"):
        c["token"] = env["SBHUB_TG_TOKEN"].strip()
    if env.get("SBHUB_TG_ADMINS"):
        c["admins"] = [int(x) for x in re.findall(r"-?\d+", env["SBHUB_TG_ADMINS"])]
    if "SBHUB_TG_VIA" in env:
        c["via"] = env["SBHUB_TG_VIA"].strip()
    return c


def notify(h, text, markup=None):
    """Оповещение всем админам пульта (если пульт настроен и уведомления не выключены кнопкой). -> True, если отправлено."""
    c = effective(h)
    if not (c.get("token") and c.get("admins")) or c.get("notify") is False:
        return False
    ok = False
    for a in c["admins"]:
        try:
            tg_request(h, c["token"], "sendMessage", c.get("via"), chat_id=a, text=text[:4000],
                       parse_mode="HTML", disable_web_page_preview=True, **({"reply_markup": markup} if markup else {}))
            ok = True
        except RuntimeError as ex:
            log.warning("tg: оповещение не отправлено: %s", ex)
            heal(h, c.get("via"))
    return ok


def request_notice(h, name, sub):
    """Программа просит доступ к подписке: оповещение админам с кнопками решения."""
    what = f"подписку <b>{html.escape(sub)}</b>" if sub else "VPN (подписку не указала или такой нет)"
    notify(h, f"📨 Запрос на доступ: профиль <b>{html.escape(name)}</b> просит {what}",
           kb(*req_rows(h, name, sub)))
def e(x):
    return html.escape(str(x))


def kb(*rows):
    return {"inline_keyboard": [list(r) for r in rows if r]}


def b(text, data):
    return {"text": text, "callback_data": data}


def grid(buttons, per=2):
    return [buttons[i:i + per] for i in range(0, len(buttons), per)]


def req_rows(h, n, sub):
    """Кнопки решения по запросу. Подписка не указана: одобрение отдельной кнопкой на каждую подписку (номер в списке)."""
    if sub:
        return [[b(f"✅ {n}", f"ra:{n}"), b(f"⛔ {n}", f"rd:{n}"), b("🗑", f"rx:{n}")]]
    return [[b(f"✅ {n} → {s}"[:40], f"ra:{n}:{i}")] for i, s in enumerate(sorted(h.cfg["subs"]))] + \
           [[b(f"⛔ {n}", f"rd:{n}"), b("🗑", f"rx:{n}")]]


class Bot:
    def __init__(self, h):
        self.h, self.offset, self.sig = h, 0, None
        self.wait = {}                                  # id админа -> что ждём следующим сообщением

    def conf(self):
        return effective(self.h)

    def api(self, method, http_timeout=15, **params):
        c = self.conf()
        return tg_request(self.h, c["token"], method, c.get("via"), http_timeout, **params)

    def ack(self, cid):
        try:
            self.api("answerCallbackQuery", callback_query_id=cid)
        except RuntimeError:
            pass

    def send(self, chat, text, markup=None):
        try:
            return self.api("sendMessage", chat_id=chat, text=text[:4000], parse_mode="HTML",
                            disable_web_page_preview=True, **({"reply_markup": markup} if markup else {}))
        except RuntimeError as ex:
            log.warning("tg: сообщение не отправлено: %s", ex)

    def edit(self, chat, mid, screen):
        text, markup = screen
        try:
            self.api("editMessageText", chat_id=chat, message_id=mid, text=text[:4000], parse_mode="HTML",
                     disable_web_page_preview=True, **({"reply_markup": markup} if markup else {}))
        except RuntimeError as ex:
            if "not modified" not in str(ex):
                log.warning("tg: экран не обновлён: %s", ex)

    # ───────── экраны: -> (текст HTML, клавиатура) ─────────
    def s_main(self):
        h = self.h
        bad = [n for n in h.cfg["profiles"] if not (h.info(n)["active"] and h.info(n)["server"])]
        pend = sum(1 for r in h.cfg["requests"].values() if r.get("state", "pending") == "pending")
        text = (f"<b>Пульт sbhub</b>\nsing-box: {'работает' if h.alive() else 'остановлен'}, подписок: {len(h.cfg['subs'])}, "
                f"профилей: {len(h.cfg['profiles'])}" + (f", без сервера: {len(bad)}" if bad else "")
                + (f"\n📨 Запросов на доступ: {pend}" if pend else ""))
        on = self.conf().get("notify", True)
        return text, kb([b("🔑 Подписки", "bs"), b("🌐 Профили", "px")],
                        *([] if self.h.AUTO_APPROVE else [[b(f"📨 Запросы{f' ({pend})' if pend else ''}", "rq")]]),
                        [b("⚙️ Службы", "svs"), b("🔀 Обновление", "gt")],
                        [b("📊 Сервер", "sys"), b("📜 Логи", "lg")],
                        [b("🩺 Проверка", "ck"), b(f"🔔 Уведомления: {'вкл' if on else 'выкл'}", "nt")],
                        [b("💻 Консоль", "sh")])

    def s_subs(self):
        h = self.h
        rows = [b(f"🔑 {n} ({len(h.subnodes.get(n, []))})", f"b:{n}") for n in sorted(h.cfg["subs"])]
        return (f"<b>Подписки</b>\nСсылки и HWID хранятся только здесь, программы просят доступ сами. "
                f"Общий HWID: {'задан' if h.cfg.get('hwid') else 'нет'}",
                kb(*grid(rows), [b("➕ Добавить подписку", "bn"), b("🆔 Общий HWID", "hw")], [b("« Назад", "m")]))

    def s_sub(self, n):
        h = self.h
        if n not in h.cfg["subs"]:
            return self.s_subs()
        s = h.cfg["subs"][n]
        use = sorted(h.cfg["profiles"])
        text = (f"<b>{e(n)}</b>\nСерверов: {len(h.subnodes.get(n, []))}\nHWID: {'свой' if s.get('hwid') else 'общий' if h.cfg.get('hwid') else 'нет'}\n"
                f"Профили: {e(', '.join(use) or '—')}")
        return text, kb([b("🔄 Обновить", f"br:{n}"), b("🗑 Удалить", f"bd:{n}")], [b("« Назад", "bs")])

    def s_requests(self):
        rq = self.h.cfg["requests"]
        if not rq:
            return ("<b>Запросы на доступ</b>\nЗапросов нет. Когда программа попросит доступ к подписке, она появится здесь.",
                    kb([b("« Назад", "m")]))
        lines, rows = ["<b>Запросы на доступ</b>"], []
        for n, r in sorted(rq.items()):
            lines.append(f"{e(n)} → подписка {e(r.get('sub') or 'любая (выбери кнопкой)')}: "
                         f"{'ждёт решения' if r.get('state', 'pending') == 'pending' else 'отклонён'}")
            rows += req_rows(self.h, n, r.get("sub"))
        return "\n".join(lines), kb(*rows, [b("« Назад", "m")])

    def s_proxy(self):
        h = self.h
        rows = [b(f"{'✅' if h.info(n)['active'] and h.info(n)['server'] else '⚠️'} {n}", f"p:{n}")
                for n in sorted(h.cfg["profiles"])]
        return "<b>Профили</b>\nУ каждой программы свой порт, серверы общие:", kb(
            *grid(rows), [b("➕ Добавить профиль", "add"), b("🔄 Обновить подписки", "rf")], [b("« Назад", "m")])

    def s_profile(self, n):
        h = self.h
        if n not in h.cfg["profiles"]:
            return self.s_proxy()
        i = h.info(n)
        text = (f"<b>{e(n)}</b>\nПодписки: все ({len(h.cfg['subs'])})\nПорт: {i['port']}\nСервер: {e(i['server'] or '—')}\n"
                f"Всего серверов: {i['servers']}\nПроверка: {e(', '.join(h.checks(n)))}")
        return text, kb([b("🔁 Сменить сервер", f"fo:{n}"), b("📋 Серверы", f"nd:{n}:0")],
                        [b("🗑 Удалить", f"rm:{n}"), b("« Назад", "px")])

    def s_nodes(self, n, page):
        h = self.h
        tags = h.ptags.get(n, [])
        if not tags:
            return self.s_profile(n)
        pages = (len(tags) + PAGE - 1) // PAGE
        page = max(0, min(page, pages - 1))
        part = tags[page * PAGE:(page + 1) * PAGE]
        rows = [[b(f"{'▶ ' if t == h.cur.get(n) else ''}{h.names.get(t)}"[:40], f"sv:{n}:{page * PAGE + i}")]
                for i, t in enumerate(part)]
        nav = ([b("‹", f"nd:{n}:{page - 1}")] if page else []) + [b(f"{page + 1}/{pages}", "nop")] + \
              ([b("›", f"nd:{n}:{page + 1}")] if page < pages - 1 else [])
        return f"<b>{e(n)}</b>: выбери сервер", kb(*rows, nav, [b("« Назад", f"p:{n}")])

    def s_services(self):
        rows = sysctl.services()
        if not rows:
            return "<b>Службы</b>\nsupervisorctl недоступен или служб нет.", kb([b("« Назад", "m")])
        icon = lambda s: "✅" if s == "RUNNING" else "⚠️"
        return "<b>Службы supervisor</b>", kb(*grid([b(f"{icon(s)} {n}", f"s:{n}") for n, s, _ in rows]),
                                              [b("« Назад", "m")])

    def s_service(self, n):
        row = next((r for r in sysctl.services() if r[0] == n), None)
        if not row:
            return self.s_services()
        run = row[1] == "RUNNING"
        return f"<b>{e(n)}</b>\n{e(row[1])} {e(row[2])}", kb(
            [b("🔄 Перезапустить", f"sa:{n}:restart"), b("⏹ Стоп" if run else "▶️ Старт", f"sa:{n}:{'stop' if run else 'start'}")],
            [b("📜 Лог", f"l:s:{n}:stdout"), b("📜 stderr", f"l:s:{n}:stderr")], [b("« Назад", "svs")])

    def s_sys(self):
        return f"<b>Сервер</b>\n<pre>{e(sysctl.info())}</pre>", kb([b("🔄 Обновить", "sys"), b("« Назад", "m")])

    def s_check(self):
        import monitor                                  # monitor сам импортирует tgbot
        probs, _, report = monitor.check(self.h)
        head = "⚠️ Есть проблемы" if probs else "✅ Всё в порядке"
        return f"<b>Проверка</b>\n{head}\n\n{e(chr(10).join(report))}", kb([b("🔄 Повторить", "ck"), b("« Назад", "m")])

    def s_logs(self):
        return "<b>Логи</b>\nsbhub и sing-box; логи служб — в карточке службы.", kb(
            [b("sbhub", "l:hub"), b("sing-box", "l:sb")], [b("« Назад", "m")])

    def log_text(self, src):
        h = self.h
        if src == "hub":
            return "sbhub", sysctl.file_tail(h.DATA / "hub.log"), h.DATA / "hub.log"
        if src == "sb":
            return "sing-box", sysctl.file_tail(h.LOGF), h.LOGF
        _, name, stream = src.split(":")
        return f"{name} {stream}", sysctl.service_tail(name, stream), None

    def s_log(self, src):
        title, text, _ = self.log_text(src)
        back = "lg" if src in ("hub", "sb") else f"s:{src.split(':')[1]}"
        return f"<b>{e(title)}</b>\n<pre>{e(text[-3000:] or '(пусто)')}</pre>", kb(
            [b("🔄 Обновить", f"l:{src}"), b("📎 Файлом", f"lf:{src}")], [b("« Назад", back)])

    def git_auth(self):
        """(логин, токен) git: SBHUB_GIT_USER и SBHUB_GIT_TOKEN из .env сильнее data/hub.json (cfg["git"])."""
        c = self.h.cfg.get("git") or {}
        return (os.environ.get("SBHUB_GIT_USER") or c.get("user"), os.environ.get("SBHUB_GIT_TOKEN") or c.get("token"))

    def s_git(self):
        rows = gitops.repos(True)
        u, t = self.git_auth()
        head = f"<b>Обновление из git</b>\nДанные входа: {'заданы (' + e(u) + ')' if u and t else 'не заданы'}"
        if not rows:
            return head + "\nРепозитории ботов не найдены: нужен запущенный supervisor и боты в папках с .git.", kb(
                [b("🔑 Логин и токен", "gk"), b("🔄 Повторить", "gt")], [b("« Назад", "m")])
        lines = [f"• <b>{e(r['name'])}</b>: {e(', '.join(r['services']))}" for r in rows]
        return head + "\n\n" + "\n".join(lines), kb(
            *grid([b(f"📁 {r['name']}"[:40], f"gr:{r['id']}") for r in rows]),
            [b("🔑 Логин и токен", "gk"), b("🔄 Повторить", "gt")], [b("« Назад", "m")])

    def s_repo(self, rid):
        r = gitops.find(rid)
        if not r:
            return self.s_git()
        i = gitops.info(r["path"], self.git_auth())
        text = (f"<b>{e(r['name'])}</b>\n<code>{e(r['path'])}</code>\nСлужбы: {e(', '.join(r['services']))}\n"
                f"Ветка: {e(i['branch'])}\nRemote: {e(i['remote'])}\nКоммит: {e(i['last'])}\nСтатус: {e(i['track'])}"
                + (f"\n⚠️ Локальных изменений: {len(i['dirty'])}\n<pre>{e(chr(10).join(i['dirty'][:8]))}</pre>" if i["dirty"] else ""))
        return text, kb([b("🔍 Проверить", f"gc:{rid}"), b("⬇️ Git pull", f"gp:{rid}")],
                        [b("⬇️ Pull + перезапуск служб", f"gq:{rid}")], [b("« Назад", "gt")])

    def confirm(self, text, yes, no):
        return text, kb([b("Да", yes), b("Отмена", no)])

    # ───────── действия (в потоке) ─────────
    def do_failover(self, chat, mid, n):
        ok = self.h.failover(n, False)
        self.edit(chat, mid, self.s_profile(n))
        if not ok:
            self.send(chat, f"⚠️ {e(n)}: рабочий сервер не найден")

    def _drop(self, chat, msg):
        if msg:
            try:
                self.api("deleteMessage", chat_id=chat, message_id=msg["message_id"])      # в сообщении секрет
            except RuntimeError:
                pass

    def do_add(self, chat, a, msg=None):
        """Профиль: ИМЯ ПОДПИСКА [ПОРТ] (или ИМЯ ССЫЛКА: подписка создаётся с именем профиля). Админ добавляет без запроса."""
        if len(a) < 2:
            self.send(chat, "Формат: <code>ИМЯ ПОДПИСКА [ПОРТ]</code> (имена подписок: «Подписки» в меню)")
            return
        is_url = bool(URL_RE.fullmatch(a[1]))
        a = [a[0].lower(), a[1] if is_url else a[1].lower(), *a[2:]]            # имена только строчными
        if is_url:
            self._drop(chat, msg)
        body = {"url": a[1] if is_url else None, "sub": None if is_url else a[1], "wait": False}
        body = {k: v for k, v in body.items() if v is not None}
        if len(a) > 2 and a[2].isdigit():
            body["port"] = int(a[2])
        self.send(chat, f"⏳ Добавляю профиль «{e(a[0])}»…")
        try:
            r = self.h.register(a[0], body, approved=True)
        except self.h.ApiError as ex:
            self.send(chat, f"Не вышло: {e(ex)}")
            return
        ok = self.h.failover(a[0], True)
        self.send(chat, f"{'✅' if ok else '⚠️'} {e(a[0])}: серверов {r['servers']}, порт {r['port']}, "
                        f"сервер {e(self.h.info(a[0])['server'] or 'не найден')}", self.s_profile(a[0])[1])

    def do_sub_add(self, chat, a, msg=None):
        """Подписка: ИМЯ ССЫЛКА [hwid=… os=… osVersion=… model=…]."""
        if len(a) < 2 or not URL_RE.fullmatch(a[1]):
            self.send(chat, "Формат: <code>ИМЯ ССЫЛКА [hwid=… os=… osVersion=… model=…]</code>")
            return
        self._drop(chat, msg)
        a = [a[0].lower(), *a[1:]]
        rest = " ".join(a[2:])
        g = lambda k: (re.search(rf"\b{k}=([^,\s]+)", rest) or [None, None])[1]
        device = {key: g(k) for k, key in (("os", "x-device-os"), ("osVersion", "x-ver-os"), ("model", "x-device-model"))
                  if g(k)}
        data = {"url": a[1], **({"hwid": g("hwid")} if g("hwid") else {}), **({"device": device} if device else {})}
        self.send(chat, f"⏳ Загружаю подписку «{e(a[0])}»…")
        try:
            r = self.h.set_sub(a[0], data)
        except self.h.ApiError as ex:
            self.send(chat, f"Не вышло: {e(ex)}")
            return
        self.send(chat, f"✅ Подписка {e(a[0])}: серверов {r['servers']}", self.s_sub(a[0])[1])

    def do_hwid(self, chat, a, msg=None):
        """Общий HWID: ЗНАЧЕНИЕ [os=… osVersion=… model=…]; «-» сбрасывает HWID, одни os=… меняют только устройство."""
        if not a:
            self.send(chat, "Формат: <code>ЗНАЧЕНИЕ [os=… osVersion=… model=…]</code>, «-» сбрасывает")
            return
        self._drop(chat, msg)
        val = None if "=" in a[0] else a[0]
        rest = " ".join(a if val is None else a[1:])
        g = lambda k: (re.search(rf"\b{k}=([^,\s]+)", rest) or [None, None])[1]
        device = {key: g(k) for k, key in (("os", "x-device-os"), ("osVersion", "x-ver-os"), ("model", "x-device-model"))
                  if g(k)}
        self.h.hwid_set({**({"hwid": "" if val == "-" else val} if val is not None else {}),
                         **({"device": device} if device else {})})
        self.send(chat, "✅ Общий HWID обновлён, подписки перезагружаются", self.s_subs()[1])

    def do_sub_refresh(self, chat, mid, n):
        try:
            self.h.set_sub(n, {"refresh": True})
        except self.h.ApiError as ex:
            self.send(chat, f"Не вышло: {e(ex)}")
        self.edit(chat, mid, self.s_sub(n))

    def do_request(self, chat, mid, n, ok, sub=None):
        try:
            self.h.approve(n, sub) if ok else self.h.deny(n)
        except self.h.ApiError as ex:
            self.send(chat, f"Не вышло: {e(ex)}")
        self.edit(chat, mid, self.s_requests())

    def do_service(self, chat, mid, n, act):
        ok, out = sysctl.action(n, act)
        self.edit(chat, mid, self.s_service(n))
        self.send(chat, f"{'✅' if ok else '❌'} {e(n)}: {e(act)}\n<pre>{e(out[-800:])}</pre>")

    def do_git_auth(self, chat, a, msg=None):
        """Логин и токен git: ЛОГИН ТОКЕН; «-» стирает сохранённые. Сообщение с токеном удаляется."""
        self._drop(chat, msg)
        if a == ["-"]:
            with self.h.lock:
                self.h.cfg.pop("git", None)
                self.h.save()
            self.send(chat, "✅ Данные входа git стёрты", self.s_git()[1])
            return
        if len(a) != 2:
            self.send(chat, "Формат: <code>ЛОГИН ТОКЕН</code>, «-» стирает")
            return
        with self.h.lock:
            self.h.cfg["git"] = {"user": a[0], "token": a[1]}
            self.h.save()
        self.send(chat, f"✅ Данные входа git сохранены ({e(a[0])}). Сообщение с токеном удалено.", self.s_git()[1])

    def git_report(self, chat, rid, title, ok, out):
        """Ответ git как есть. Не хватило логина или токена: кнопка ввода."""
        auth = not ok and gitops.needs_auth(out)
        self.send(chat, f"{'✅' if ok else '❌'} {e(title)}\n<pre>{e(out[-3000:])}</pre>"
                        + ("\n🔑 Git просит доступ: логин и токен не заданы или не подошли." if auth else ""),
                  kb(*([[b("🔑 Ввести логин и токен", "gk")]] if auth else []), [b("📁 Репозиторий", f"gr:{rid}")]))

    def do_git_check(self, chat, mid, rid):
        r = gitops.find(rid)
        if not r:
            self.edit(chat, mid, self.s_git())
            return
        ok, out = gitops.check(r["path"], self.git_auth())
        self.edit(chat, mid, self.s_repo(rid))
        self.git_report(chat, rid, f"{r['name']}: git fetch", ok, out)

    def do_git_pull(self, chat, mid, rid, restart=False):
        r = gitops.find(rid)
        if not r:
            self.edit(chat, mid, self.s_git())
            return
        old = gitops.head(r["path"])
        ok, out = gitops.pull(r["path"], self.git_auth())
        self.edit(chat, mid, self.s_repo(rid))
        self.git_report(chat, rid, f"{r['name']}: git pull", ok, out)
        if not (ok and restart):
            return
        me = gitops.self_services()                     # службу с самим sbhub перезапускаем последней
        others = [n for n in r["services"] if n not in me]
        failed = self.restart_watch(chat, others)
        if failed and old and gitops.head(r["path"]) != old:
            self.roll_back(chat, r, old, failed, others)
        elif failed:
            self.send(chat, f"❌ Не работают: {e(', '.join(failed))}. Новых коммитов не было, откатывать нечего.")
        for n in r["services"]:
            if n in me:                                  # пульт перезапускается после всех проверок
                self.send(chat, f"🔄 Перезапускаю {e(n)} (в ней работает пульт, он вернётся сам)")
                if old and gitops.head(r["path"]) != old:  # пришёл новый код: под присмотром сторожа
                    selfupdate.restart(self.h, r["path"], old, n)
                else:
                    sysctl.action(n, "restart")

    def restart_watch(self, chat, names):
        """Перезапускает службы и следит за ними UPDATE_WATCH секунд. -> список тех, что не встали."""
        bad, pids = set(), {}
        for n in names:
            res, o = sysctl.action(n, "restart")
            self.send(chat, f"{'✅' if res else '❌'} {e(n)}: restart\n<pre>{e(o[-500:])}</pre>")
            if not res:
                bad.add(n)
        if names:
            self.send(chat, f"⏳ Слежу {sysctl.UPDATE_WATCH} с, что службы не падают")
        end = time.time() + sysctl.UPDATE_WATCH
        while names:
            time.sleep(3)
            sysctl._svc[0] = 0.0                         # нужен свежий status, не из кэша
            rows = {x[0]: x for x in sysctl.services()}
            for n in names:
                _, st, rest = rows.get(n, (n, "UNKNOWN", ""))
                m = re.search(r"pid (\d+)", rest)
                if st in ("BACKOFF", "FATAL", "EXITED") or (m and pids.setdefault(n, m[1]) != m[1]):
                    bad.add(n)
            if time.time() >= end:
                bad |= {n for n in names if rows.get(n, (n, "", ""))[1] != "RUNNING"}
                break
        return [n for n in names if n in bad]

    def roll_back(self, chat, r, old, failed, names):
        """Службы не встали после обновления: отправляет отчёт, возвращает прежний коммит и перезапускает."""
        import monitor                                   # здесь: monitor сам импортирует tgbot
        path, auth = r["path"], self.git_auth()
        git = lambda *a: gitops.run(path, auth, *a, timeout=60)[1]
        report = [f"Репозиторий: {path}", f"Было: {old}", f"Стало: {gitops.head(path)}",
                  "== коммиты ==", git("log", "--oneline", f"{old}..HEAD"),
                  "== файлы ==", git("diff", "--stat", old, "HEAD"), "== git status ==", git("status", "-sb")]
        reasons = []
        sysctl._svc[0] = 0.0
        rows = {x[0]: x for x in sysctl.services()}
        for n in failed:
            err, out = (sysctl.service_tail(n, s, 20000) for s in ("stderr", "stdout"))
            reason = monitor.crash_reason(err if err.strip() else out)
            reasons.append(f"<b>{e(n)}</b>\n<pre>{e(reason[-600:])}</pre>")
            report += [f"== {n}: {' '.join(rows.get(n, (n, 'UNKNOWN', ''))[1:])} ==", reason,
                       "-- stderr --", err, "-- stdout --", out]
        text = monitor.TOKEN.sub("***", gitops.scrub("\n".join(report), auth))
        self.send(chat, "❌ После обновления не встали службы, откатываю.\n" + "\n".join(reasons)[:3500])
        try:
            self.api("sendDocument", http_timeout=60, files={"document": ("update-fail.txt", text.encode())}, chat_id=chat)
        except RuntimeError as ex:                       # отчёт не ушёл: откат всё равно нужен
            log.warning("tg: отчёт об обновлении не отправлен: %s", ex)
        ok, out = gitops.rollback(path, old)
        if not ok:
            self.send(chat, f"❌ Откат не удался\n<pre>{e(out[-2000:])}</pre>")
            return
        self.send(chat, f"↩️ Вернул коммит <code>{old[:7]}</code>")
        still = self.restart_watch(chat, names)
        self.send(chat, f"❌ И после отката не работают: {e(', '.join(still))}" if still else "✅ После отката службы работают")

    # ───────── приём ─────────
    def admin(self, uid):
        return uid in (self.conf().get("admins") or [])

    def on_message(self, msg):
        chat, uid = msg["chat"]["id"], (msg.get("from") or {}).get("id")
        text = (msg.get("text") or "").strip()
        if msg["chat"].get("type") != "private" or not text:
            return
        if not self.admin(uid):
            self.send(chat, f"Нет доступа. Твой id: <code>{uid}</code>\nДобавить: <code>python hub.py tg --admin {uid}</code>")
            return
        if self.wait.get(uid) == "sh" and (not text.startswith("/") or "/" in text.split()[0][1:]):   # /usr/bin/… тоже команда
            self.console(chat, uid, msg, text)
            return
        if text.startswith("/"):
            cmd, *a = text.split()
            cmd = cmd.split("@")[0][1:].lower()
            self.wait.pop(uid, None)
            if cmd in ("start", "menu"):
                t, m = self.s_main()
                self.send(chat, t, m)
            elif cmd == "help":
                self.send(chat, HELP)
            elif cmd == "sh":
                if a:
                    self.console(chat, uid, msg, text.split(None, 1)[1])
                else:
                    self.wait[uid] = "sh"
                    self.send(chat, *self.s_console())
            elif cmd == "git":
                t, m = self.s_git()
                self.send(chat, t, m)
            elif cmd in ("add", "sub", "hwid", "gitauth"):
                fn = {"add": self.do_add, "sub": self.do_sub_add, "hwid": self.do_hwid, "gitauth": self.do_git_auth}[cmd]
                threading.Thread(target=self.safe, args=(fn, chat, a), kwargs={"msg": msg}, daemon=True).start()
            else:
                self.send(chat, "Не знаю такой команды: /menu")
        else:
            want = self.wait.pop(uid, None)
            if want in ("add", "sub", "hwid", "gitauth"):
                fn = {"add": self.do_add, "sub": self.do_sub_add, "hwid": self.do_hwid, "gitauth": self.do_git_auth}[want]
                threading.Thread(target=self.safe, args=(fn, chat, text.split()), kwargs={"msg": msg}, daemon=True).start()

    busy, cwd = False, None                              # консоль: идёт ли команда и текущая папка

    def s_console(self):
        return (f"<b>Консоль</b>\n<code>{e(self.cwd or sysctl.HOME)}</code>\nПришли команду. Таймаут {sysctl.SHELL_TIMEOUT} с, "
                "интерактивные программы (nano, top) не работают.", kb([b("✖️ Выйти из консоли", "shx")]))

    def console(self, chat, uid, msg, cmd):
        """Команда на сервере. Сюда попадает только админ из личного чата (проверено в on_message)."""
        if time.time() - msg.get("date", 0) > 120:       # после перезапуска Telegram может прислать команду повторно
            self.send(chat, "Старая команда пропущена, пришли ещё раз")
        elif cmd in ("exit", "выход"):
            self.wait.pop(uid, None)
            self.send(chat, *self.s_main())
        elif self.busy:
            self.send(chat, "⏳ Ещё выполняется предыдущая команда")
        else:
            self.busy = True
            log.info("tg: консоль: %s", cmd.split()[0].split("=")[0][:30])     # без аргументов: в них бывают секреты
            threading.Thread(target=self.safe, args=(self.do_shell, chat, cmd), daemon=True).start()

    def do_shell(self, chat, cmd):
        try:
            rc, out, self.cwd = sysctl.shell(cmd, self.cwd)
        finally:
            self.busy = False
        shown = out[-3000:]
        while len(e(shown)) > 3500:
            shown = shown[500:]
        head = f"<code>{e(self.cwd)}</code> · " + ("⏱ остановлено по таймауту" if rc is None else f"код {rc}")
        self.send(chat, head + (f"\n<pre>{e(shown)}</pre>" if shown.strip() else ""))
        if len(shown) < len(out):
            self.api("sendDocument", http_timeout=60, files={"document": ("output.txt", out.encode())}, chat_id=chat)

    def safe(self, fn, chat, *a, **kw):
        try:
            fn(chat, *a, **kw)
        except Exception as ex:  # noqa: BLE001
            log.exception("tg: действие не выполнено")
            self.send(chat, f"Ошибка: {e(clean(type(ex).__name__ + ': ' + str(ex), self.conf().get('token')))[:500]}")

    def on_callback(self, cb):
        chat, mid = cb["message"]["chat"]["id"], cb["message"]["message_id"]
        uid = (cb.get("from") or {}).get("id")
        threading.Thread(target=self.ack, args=(cb["id"],), daemon=True).start()      # ответ на нажатие параллельно с экраном
        if not self.admin(uid):
            return
        d = (cb.get("data") or "").split(":")
        k, n = d[0], d[1] if len(d) > 1 else ""
        if k != "sh" and self.wait.get(uid) == "sh":     # нажали другую кнопку: консоль закрыта
            self.wait.pop(uid)
        scr = self.edit
        bg = lambda fn, *a: threading.Thread(target=self.safe, args=(fn, chat, *a), daemon=True).start()
        # медленный экран (подпроцесс): сразу «⏳», готовый экран собирается в потоке
        slow = lambda fn, *a: (scr(chat, mid, ("⏳ Загружаю…", None)), bg(lambda c: self.edit(c, mid, fn(*a))))
        if k in ("m", "shx"):
            scr(chat, mid, self.s_main())
        elif k == "sh":
            self.wait[uid] = "sh"
            scr(chat, mid, self.s_console())
        elif k == "px":
            scr(chat, mid, self.s_proxy())
        elif k == "p":
            scr(chat, mid, self.s_profile(n))
        elif k == "nd":
            scr(chat, mid, self.s_nodes(n, int(d[2])))
        elif k == "sv":
            tags = self.h.ptags.get(n, [])
            if int(d[2]) < len(tags):
                self.h.select(n, tags[int(d[2])])
            scr(chat, mid, self.s_nodes(n, int(d[2]) // PAGE))
        elif k == "fo":
            scr(chat, mid, (f"⏳ Подбираю сервер для «{e(n)}»…", None))
            bg(lambda c: self.do_failover(c, mid, n))
        elif k == "rf":
            scr(chat, mid, ("⏳ Обновляю подписки…", None))
            bg(lambda c: (self.h.refresh_all(), self.edit(c, mid, self.s_proxy())))
        elif k == "add":
            self.wait[uid] = "add"
            scr(chat, mid, ("Пришли одним сообщением: <code>ИМЯ ПОДПИСКА [ПОРТ]</code>\n(имена подписок: «Подписки» в меню)",
                            kb([b("Отмена", "px")])))
        elif k == "bs":
            scr(chat, mid, self.s_subs())
        elif k == "b":
            scr(chat, mid, self.s_sub(n))
        elif k == "bn":
            self.wait[uid] = "sub"
            scr(chat, mid, ("Пришли одним сообщением: <code>ИМЯ ССЫЛКА [hwid=… os=… osVersion=… model=…]</code>\n"
                            "Сообщение со ссылкой будет удалено.", kb([b("Отмена", "bs")])))
        elif k == "hw":
            self.wait[uid] = "hwid"
            scr(chat, mid, ("Пришли одним сообщением: <code>ЗНАЧЕНИЕ [os=… osVersion=… model=…]</code>\n"
                            "Общий для всех подписок, «-» сбрасывает. Сообщение будет удалено.", kb([b("Отмена", "bs")])))
        elif k == "br":
            scr(chat, mid, ("⏳ Обновляю подписку…", None))
            bg(lambda c: self.do_sub_refresh(c, mid, n))
        elif k == "bd":
            scr(chat, mid, self.confirm(f"Удалить подписку «{e(n)}»? Ссылка и HWID будут стёрты.", f"bdy:{n}", f"b:{n}"))
        elif k == "bdy":
            try:
                self.h.delete_sub(n)
                scr(chat, mid, self.s_subs())
            except self.h.ApiError as ex:
                scr(chat, mid, (f"Не вышло: {e(ex)}", kb([b("« Назад", f"b:{n}")])))
        elif k == "rq":
            scr(chat, mid, self.s_requests())
        elif k in ("ra", "rd"):
            scr(chat, mid, ("⏳ Применяю решение…", None))
            subs = sorted(self.h.cfg["subs"])
            sub = subs[int(d[2])] if len(d) > 2 and d[2].isdigit() and int(d[2]) < len(subs) else None
            bg(lambda c: self.do_request(c, mid, n, k == "ra", sub))
        elif k == "rx":
            try:
                self.h.forget_request(n)
            except self.h.ApiError:
                pass
            scr(chat, mid, self.s_requests())
        elif k == "rm":
            scr(chat, mid, self.confirm(f"Удалить профиль «{e(n)}»? Бот, который его использует, потеряет прокси.",
                                        f"rmy:{n}", f"p:{n}"))
        elif k == "rmy":
            try:
                self.h.unregister(n)
            except self.h.ApiError:
                pass
            scr(chat, mid, self.s_proxy())
        elif k == "svs":
            slow(self.s_services)
        elif k == "s":
            scr(chat, mid, self.s_service(n))
        elif k == "sa":
            scr(chat, mid, self.confirm(f"{e(d[2])} службы «{e(n)}»?", f"say:{n}:{d[2]}", f"s:{n}"))
        elif k == "say":
            scr(chat, mid, (f"⏳ {e(d[2])} «{e(n)}»…", None))
            bg(lambda c: self.do_service(c, mid, n, d[2]))
        elif k == "sys":
            slow(self.s_sys)
        elif k == "lg":
            scr(chat, mid, self.s_logs())
        elif k == "l":
            src = ":".join(d[1:])
            slow(self.s_log, src) if src.startswith("s:") else scr(chat, mid, self.s_log(src))
        elif k == "gt":
            slow(self.s_git)
        elif k == "gr":
            slow(self.s_repo, n)
        elif k == "gk":
            self.wait[uid] = "gitauth"
            scr(chat, mid, ("Пришли одним сообщением: <code>ЛОГИН ТОКЕН</code>, «-» стирает сохранённые.\n"
                            "Сообщение с токеном будет удалено.", kb([b("Отмена", "gt")])))
        elif k == "gc":
            scr(chat, mid, ("⏳ git fetch…", None))
            bg(lambda c: self.do_git_check(c, mid, n))
        elif k == "gp":
            scr(chat, mid, ("⏳ git pull…", None))
            bg(lambda c: self.do_git_pull(c, mid, n))
        elif k == "gq":
            scr(chat, mid, self.confirm("git pull и перезапуск всех служб этого репозитория?", f"gqy:{n}", f"gr:{n}"))
        elif k == "gqy":
            scr(chat, mid, ("⏳ git pull…", None))
            bg(lambda c: self.do_git_pull(c, mid, n, True))
        elif k == "ck":
            slow(self.s_check)
        elif k == "nt":
            with self.h.lock:
                t = dict(self.h.cfg.get("tg") or {})
                t["notify"] = not t.get("notify", True)
                self.h.cfg["tg"] = t
                self.h.save()
            scr(chat, mid, self.s_main())
        elif k == "lf":
            _, text, path = self.log_text(":".join(d[1:]))
            data = (path.read_bytes()[-2_000_000:] if path and path.exists() else text.encode())
            self.api("sendDocument", http_timeout=60, files={"document": ("log.txt", data)}, chat_id=chat)

    def loop(self):
        fails = 0
        while True:
            c = self.conf()
            if not c.get("token"):
                time.sleep(5)
                continue
            try:
                if c["token"] != self.sig:
                    self.offset = 0
                    self.api("setMyCommands", commands=[{"command": k, "description": v} for k, v in COMMANDS])
                    self.sig = c["token"]
                    log.info("tg: пульт запущен")
                for u in self.api("getUpdates", http_timeout=45, offset=self.offset, timeout=30,
                                  allowed_updates=["message", "callback_query"]):
                    self.offset = u["update_id"] + 1
                    if "message" in u:
                        self.on_message(u["message"])
                    elif "callback_query" in u:
                        self.on_callback(u["callback_query"])
                fails = 0
            except Exception as ex:  # noqa: BLE001
                fails += 1
                heal(self.h, c.get("via"))
                if fails in (1, 10) or fails % 60 == 0:
                    log.warning("tg: %s", clean(ex, c.get("token")))
                time.sleep(min(2 * fails, 15))


def start(h):
    threading.Thread(target=Bot(h).loop, daemon=True, name="tgbot").start()
