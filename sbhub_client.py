"""Клиент sbhub для ботов: один файл, только стандартная библиотека. Скопируй его в бота или добавь путь:
    import sys; sys.path.insert(0, "/sdcard/Shared/sbhub")
    from sbhub_client import Hub

    hub = Hub("mybot", sub="main", check=["https://api.telegram.org/"])   # подписка хранится в sbhub, не в боте
    hub.ensure()                       # просит доступ, ждёт рабочий сервер; повторные вызовы безопасны
                                       # новый профиль ждёт одобрения админа sbhub (hub.pending): пока бот идёт напрямую
    requests.get(url, proxies=hub.proxies())          # socks5h://127.0.0.1:<свой порт>
    AiohttpSession(proxy=hub.aiohttp_proxy())         # для aiogram (нужен aiohttp-socks)
    hub.nudge("таймаут")               # сеть подвела: демон в фоне проверит профиль и сменит сервер
    hub.other()                        # сервис не пускает с этого сервера (403, капча, регион): дать другой

Если демон не запущен, proxies() и aiohttp_proxy() возвращают None (бот ходит напрямую) и раз в минуту пробуют снова."""
import json
import os
import threading
import time
import urllib.error
import urllib.request

API = os.environ.get("SBHUB_API", "http://127.0.0.1:20900")
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))      # локальный адрес, системный прокси не нужен


def _req(method, path, body=None, timeout=10):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(API + path, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with _opener.open(r, timeout=timeout) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read()).get("error")
        except Exception:  # noqa: BLE001
            msg = e.reason
        raise RuntimeError(f"sbhub {e.code}: {msg}")


def set_sub(name, url, hwid=None, device=None):
    """Передаёт подписку в sbhub (для утилит настройки; обычным программам не нужна). -> {name, servers, profiles}."""
    return _req("PUT", f"/subs/{name}", {k: v for k, v in (("url", url), ("hwid", hwid), ("device", device)) if v}, timeout=60)


def subs():
    """Подписки sbhub (без ссылок): {имя: {servers, hwid, profiles}}."""
    return _req("GET", "/subs").get("subs", {})


class Hub:
    def __init__(self, name, url=None, check=None, port=None, hwid=None, device=None, keepalive=True, sub=None):
        """sub: имя подписки в sbhub (рекомендуется). url, hwid, device: старый способ, ссылка отправляется в sbhub."""
        self.name, self.port, self.error, self.pending = name, port, "", False
        self._body = {k: v for k, v in (("sub", sub), ("url", url), ("check", check), ("port", port), ("hwid", hwid),
                                        ("device", device), ("keepalive", keepalive)) if v is not None}
        self._ok, self._try, self._nudge, self._other = False, 0.0, 0.0, 0.0

    def ensure(self, wait=True):
        """Регистрирует профиль в демоне. wait: ждать, пока найден рабочий сервер (до 4 минут). -> True, если демон ответил."""
        self._try = time.time()
        try:
            info = _req("PUT", f"/profiles/{self.name}", {**self._body, "wait": wait}, timeout=240 if wait else 20)
            self.pending = bool(info.get("pending"))
            if self.pending:                                   # админ sbhub ещё не одобрил доступ
                self._ok, self.error = False, "доступ ждёт одобрения админа sbhub"
                return False
            self.port, self._ok, self.error = info["port"], True, ""
        except (OSError, RuntimeError) as e:
            self._ok, self.error = False, str(e)
        return self._ok

    def _retry(self):
        if not self._ok and time.time() - self._try > 60:
            self._try = time.time()
            threading.Thread(target=self.ensure, args=(False,), daemon=True).start()

    def proxies(self):
        """-> {"http": ..., "https": ...} для requests или None (демон недоступен: идти напрямую)."""
        self._retry()
        if not (self._ok and self.port):
            return None
        u = f"socks5h://127.0.0.1:{self.port}"
        return {"http": u, "https": u}

    def aiohttp_proxy(self):
        """-> socks5://… для aiohttp-socks или None."""
        p = self.proxies()
        return p["http"].replace("socks5h", "socks5", 1) if p else None

    def failover(self, check=True):
        """Синхронно: проверить профиль и при необходимости сменить сервер. -> True, если работает."""
        try:
            return bool(_req("POST", f"/profiles/{self.name}/failover", {"check": check}, timeout=240).get("ok"))
        except (OSError, RuntimeError) as e:
            if isinstance(e, OSError) or "sbhub 404" in str(e):      # демон лёг или забыл профиль: зарегистрироваться заново
                self._ok, self._try = False, 0.0
            return False

    def nudge(self, reason=""):
        """Из любого потока: сеть подвела, в фоне проверить профиль (не чаще раза в 30 с)."""
        if not self._ok or time.time() - self._nudge < 30:
            return
        self._nudge = time.time()
        threading.Thread(target=self.failover, daemon=True).start()

    def other(self):
        """Синхронно: сменить сервер на другой, даже если текущий проходит проверки (не чаще раза в 30 с).
        -> True, если сменён: запрос можно повторить."""
        if not self._ok or time.time() - self._other < 30:
            return False
        self._other = time.time()
        try:
            return bool(_req("POST", f"/profiles/{self.name}/other", {}, timeout=240).get("ok"))
        except (OSError, RuntimeError) as e:
            if isinstance(e, OSError) or "нет такого профиля" in str(e):
                self._ok, self._try = False, 0.0
            return False

    def nodes(self):
        return _req("GET", f"/profiles/{self.name}/nodes").get("nodes", [])

    def select(self, tag):
        return bool(_req("POST", f"/profiles/{self.name}/select", {"tag": tag}).get("ok"))
