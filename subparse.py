"""Разбор подписок прокси (vless, vmess, trojan, shadowsocks, hysteria, hysteria2, tuic, socks; список ссылок, base64,
JSON sing-box и JSON-массив конфигов Xray) -> outbound'ы sing-box."""
import base64
import json
import logging
import re
from urllib.parse import parse_qs, unquote, urlsplit

import requests

log = logging.getLogger("sbhub")

_FP = {"chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized"}
_SS = {"aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "none",
       "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "rc4-md5",
       "chacha20-ietf", "xchacha20"}


def _b64(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "ignore")


def _q(qs, key, default=""):
    v = qs.get(key)
    return v[0] if v and v[0] is not None else default


def _on(v):
    return str(v).lower() in ("1", "true")


def _tls(qs, host, security):
    if security not in ("tls", "reality", "xtls"):
        return None
    tls = {"enabled": True, "server_name": _q(qs, "sni") or _q(qs, "peer") or _q(qs, "host") or host}
    if _on(_q(qs, "allowInsecure")) or _on(_q(qs, "insecure")) or _on(_q(qs, "allow_insecure")):
        tls["insecure"] = True
    alpn = [a for a in _q(qs, "alpn").split(",") if a]
    if alpn:
        tls["alpn"] = alpn
    fp = _q(qs, "fp")
    if security == "reality":
        if not _q(qs, "pbk"):
            raise ValueError("reality без публичного ключа")
        tls["reality"] = {"enabled": True, "public_key": _q(qs, "pbk"), "short_id": _q(qs, "sid")}
        fp = fp if fp in _FP else "chrome"
    if fp in _FP:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    return tls


def _transport(net, qs):
    path, host = _q(qs, "path"), _q(qs, "host")
    if net == "ws":
        p, t = path or "/", {"type": "ws"}
        m = re.search(r"[?&]ed=(\d+)", p)
        if m:
            t["max_early_data"] = int(m[1])
            t["early_data_header_name"] = "Sec-WebSocket-Protocol"
            p = re.sub(r"[?&]ed=\d+", "", p) or "/"
        t["path"] = p
        if host:
            t["headers"] = {"Host": host}
        return t
    if net == "grpc":
        return {"type": "grpc", "service_name": _q(qs, "serviceName") or path}
    if net in ("http", "h2") or (net in ("tcp", "", "raw") and _q(qs, "headerType") == "http"):
        t = {"type": "http", "path": path or "/"}
        if host:
            t["host"] = host.split(",")
        return t
    if net == "httpupgrade":
        t = {"type": "httpupgrade", "path": path or "/"}
        if host:
            t["host"] = host
        return t
    if net in ("tcp", "", "raw", "none"):
        return None
    raise ValueError(f"транспорт {net} не поддерживается")


def _base(u, typ):
    if not u.hostname or not u.port:
        raise ValueError("нет адреса или порта")
    return {"type": typ, "server": u.hostname, "server_port": u.port}, unquote(u.fragment) or f"{u.hostname}:{u.port}"


def _xhttp(u, proto):
    """Сервер с транспортом xhttp: настройки в формате Xray (sing-box этот транспорт не умеет)."""
    qs = parse_qs(u.query)
    base, name = _base(u, proto)
    host, port = base["server"], base["server_port"]
    sec = _q(qs, "security", "tls" if proto == "trojan" else "none")
    xh = {"path": _q(qs, "path") or "/", "mode": _q(qs, "mode") or "auto"}
    if _q(qs, "host"):
        xh["host"] = _q(qs, "host")
    if _q(qs, "extra"):
        xh["extra"] = json.loads(_q(qs, "extra"))
    st = {"network": "xhttp", "security": sec, "xhttpSettings": xh}
    sni, fp = _q(qs, "sni") or _q(qs, "peer") or _q(qs, "host") or host, _q(qs, "fp")
    if sec == "reality":
        st["realitySettings"] = {"serverName": sni, "fingerprint": fp or "chrome", "password": _q(qs, "pbk"),
                                 "publicKey": _q(qs, "pbk"), "shortId": _q(qs, "sid"), "spiderX": _q(qs, "spx")}
    elif sec == "tls":
        tls = {"serverName": sni, "fingerprint": fp or "chrome"}
        if _q(qs, "alpn"):
            tls["alpn"] = [a for a in _q(qs, "alpn").split(",") if a]
        if _on(_q(qs, "allowInsecure")) or _on(_q(qs, "insecure")):
            tls["allowInsecure"] = True
        st["tlsSettings"] = tls
    if proto == "vless":
        user = {"id": unquote(u.username or ""), "encryption": _q(qs, "encryption") or "none"}
        if _q(qs, "flow"):
            user["flow"] = _q(qs, "flow")
        settings = {"vnext": [{"address": host, "port": port, "users": [user]}]}
    else:
        settings = {"servers": [{"address": host, "port": port, "password": unquote(u.username or "")}]}
    return {"type": "xray", "server": host, "server_port": port,
            "xray": {"protocol": proto, "settings": settings, "streamSettings": st}}, name


def _vless(u):
    qs = parse_qs(u.query)
    if _q(qs, "type") in ("xhttp", "splithttp"):
        return _xhttp(u, "vless")
    o, name = _base(u, "vless")
    o["uuid"] = unquote(u.username or "")
    if _q(qs, "encryption") not in ("", "none"):
        raise ValueError("vless encryption не поддерживается")
    if _q(qs, "flow").startswith("xtls-rprx-vision"):
        o["flow"] = "xtls-rprx-vision"
    else:
        o["packet_encoding"] = "xudp"
    tls = _tls(qs, o["server"], _q(qs, "security"))
    if tls:
        o["tls"] = tls
    tr = _transport(_q(qs, "type", "tcp"), qs)
    if tr:
        o["transport"] = tr
    return o, name


def _vmess(raw):
    d = json.loads(_b64(raw))
    qs = {"path": [d.get("path") or ""], "host": [d.get("host") or ""], "serviceName": [d.get("path") or ""],
          "headerType": [d.get("type") or ""], "sni": [d.get("sni") or ""], "alpn": [d.get("alpn") or ""],
          "fp": [d.get("fp") or ""]}
    scy = d.get("scy") or "auto"
    o = {"type": "vmess", "server": d["add"], "server_port": int(d["port"]), "uuid": d["id"],
         "security": scy if scy in ("auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305") else "auto",
         "alter_id": int(d.get("aid") or 0), "packet_encoding": "xudp"}
    tls = _tls(qs, o["server"], "tls" if str(d.get("tls")).lower() in ("tls", "1", "true") else "")
    if tls:
        o["tls"] = tls
    tr = _transport(d.get("net") or "tcp", qs)
    if tr:
        o["transport"] = tr
    return o, d.get("ps") or f"{o['server']}:{o['server_port']}"


def _trojan(u):
    qs = parse_qs(u.query)
    if _q(qs, "type") in ("xhttp", "splithttp"):
        return _xhttp(u, "trojan")
    o, name = _base(u, "trojan")
    o["password"] = unquote(u.username or "")
    tls = _tls(qs, o["server"], _q(qs, "security", "tls"))
    if tls:
        o["tls"] = tls
    tr = _transport(_q(qs, "type", "tcp"), qs)
    if tr:
        o["transport"] = tr
    return o, name


def _ss(raw):
    body, _, frag = raw.partition("#")
    main, _, query = body.partition("?")
    main = main.rstrip("/")
    if "@" in main:
        userinfo, _, hostport = main.rpartition("@")
        userinfo = unquote(userinfo)
        if ":" not in userinfo:
            userinfo = _b64(userinfo)
    else:
        userinfo, _, hostport = _b64(main).rpartition("@")
    method, _, password = userinfo.partition(":")
    host, _, port = hostport.rpartition(":")
    if method not in _SS and not method.startswith("2022-blake3-"):
        raise ValueError(f"шифр {method} не поддерживается")
    o = {"type": "shadowsocks", "server": host.strip("[]"), "server_port": int(port), "method": method,
         "password": password}
    plugin = _q(parse_qs(query), "plugin")
    if plugin:
        pn, _, opts = plugin.partition(";")
        o["plugin"] = "obfs-local" if pn in ("obfs-local", "simple-obfs") else pn
        o["plugin_opts"] = opts
    return o, unquote(frag) or f"{o['server']}:{o['server_port']}"


def _hy2(u):
    qs = parse_qs(u.query)
    o, name = _base(u, "hysteria2")
    o["password"] = unquote(u.username or "") + (":" + unquote(u.password) if u.password else "")
    if _q(qs, "obfs"):
        o["obfs"] = {"type": _q(qs, "obfs"), "password": _q(qs, "obfs-password")}
    o["tls"] = _tls(qs, o["server"], "tls")
    return o, name


def _hy1(u):
    qs = parse_qs(u.query)
    o, name = _base(u, "hysteria")
    num = lambda k: int(re.sub(r"\D", "", _q(qs, k, "100")) or 100)
    o.update(auth_str=_q(qs, "auth"), up_mbps=num("upmbps"), down_mbps=num("downmbps"))
    if _q(qs, "obfs"):
        o["obfs"] = _q(qs, "obfsParam") or _q(qs, "obfs")
    o["tls"] = _tls(qs, o["server"], "tls")
    return o, name


def _tuic(u):
    qs = parse_qs(u.query)
    o, name = _base(u, "tuic")
    cc, mode = _q(qs, "congestion_control", "bbr"), _q(qs, "udp_relay_mode", "native")
    o.update(uuid=unquote(u.username or ""), password=unquote(u.password or ""),
             congestion_control=cc if cc in ("cubic", "new_reno", "bbr") else "bbr",
             udp_relay_mode=mode if mode in ("native", "quic") else "native")
    o["tls"] = _tls(qs, o["server"], "tls")
    return o, name


def _socks(u):
    o, name = _base(u, "socks")
    o["version"] = "5"
    if u.username:
        o["username"], o["password"] = unquote(u.username), unquote(u.password or "")
    return o, name


def parse_uri(line):
    """Одна ссылка подписки -> (outbound sing-box, имя). ValueError, если протокол или параметры не поддерживаются."""
    line = line.strip()
    scheme, sep, rest = line.partition("://")
    scheme = scheme.lower()
    if not sep:
        raise ValueError("не ссылка")
    if scheme == "vmess":
        return _vmess(rest)
    if scheme == "ss":
        return _ss(rest)
    fn = {"vless": _vless, "trojan": _trojan, "hysteria2": _hy2, "hy2": _hy2, "hysteria": _hy1, "hy": _hy1,
          "tuic": _tuic, "socks": _socks, "socks5": _socks, "socks5h": _socks}.get(scheme)
    if not fn:
        raise ValueError(f"протокол {scheme} не поддерживается")
    return fn(urlsplit(line))


def _xray_node(ob):
    """Один outbound из JSON-конфига Xray -> outbound sing-box."""
    proto = ob.get("protocol")
    s, st = ob.get("settings") or {}, ob.get("streamSettings") or {}
    if proto in ("vless", "vmess"):
        v = (s.get("vnext") or [s])[0]
        u = (v.get("users") or [v])[0]
    elif proto in ("trojan", "shadowsocks", "socks"):
        v = (s.get("servers") or [s])[0]
        u = v
    elif proto == "hysteria":
        v = u = s
    else:
        raise ValueError(f"протокол {proto} не поддерживается")
    host, port = v.get("address"), v.get("port")
    if not host or not port:
        raise ValueError("нет адреса или порта")
    o = {"server": host, "server_port": int(port)}
    sec = st.get("security") or "none"
    cfg = st.get("realitySettings" if sec == "reality" else "tlsSettings") or {}
    net = st.get("network") or "tcp"
    if net in ("xhttp", "splithttp"):                  # отдаём Xray как есть, без ссылок на другие outbound'ы
        rs = st.get("realitySettings")
        if rs and rs.get("publicKey"):                 # новые Xray ждут имя password
            rs.setdefault("password", rs["publicKey"])
        return {"type": "xray", "server": host, "server_port": int(port),
                "xray": {"protocol": proto, "settings": s,
                         "streamSettings": {k: v for k, v in st.items() if k != "sockopt"}}}
    key = {"ws": "wsSettings", "grpc": "grpcSettings", "httpupgrade": "httpupgradeSettings",
           "h2": "httpSettings", "http": "httpSettings"}.get(net)
    ns = (st.get(key) or {}) if key else {}
    hh = ns.get("host") or (ns.get("headers") or {}).get("Host") or ""
    if isinstance(hh, list):
        hh = ",".join(hh)
    qs = {"sni": [cfg.get("serverName") or ""], "alpn": [",".join(cfg.get("alpn") or [])],
          "fp": [cfg.get("fingerprint") or ""], "pbk": [cfg.get("publicKey") or cfg.get("password") or ""],
          "sid": [cfg.get("shortId") or ""], "allowInsecure": ["1" if cfg.get("allowInsecure") else ""],
          "path": [ns.get("path") or ""], "host": [hh], "serviceName": [ns.get("serviceName") or ""]}
    tls = _tls(qs, host, sec if sec in ("tls", "reality") else "")
    if proto == "hysteria":
        o.update(type="hysteria2", password=(st.get("hysteriaSettings") or {}).get("auth") or u.get("auth") or "")
        if not tls:
            raise ValueError("hysteria без tls")
        o["tls"] = tls
        return o
    tr = _transport(net, qs)
    if proto == "vless":
        if (u.get("encryption") or "none") != "none":
            raise ValueError("vless encryption не поддерживается")
        o.update(type="vless", uuid=u.get("id"))
        if str(u.get("flow") or "").startswith("xtls-rprx-vision"):
            o["flow"] = "xtls-rprx-vision"
        else:
            o["packet_encoding"] = "xudp"
    elif proto == "vmess":
        scy = u.get("security") or "auto"
        o.update(type="vmess", uuid=u.get("id"), alter_id=int(u.get("alterId") or 0), packet_encoding="xudp",
                 security=scy if scy in ("auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305") else "auto")
    elif proto == "trojan":
        o.update(type="trojan", password=u.get("password"))
    elif proto == "shadowsocks":
        if u.get("method") not in _SS and not str(u.get("method")).startswith("2022-blake3-"):
            raise ValueError(f"шифр {u.get('method')} не поддерживается")
        o.update(type="shadowsocks", method=u["method"], password=u.get("password"))
    else:
        o.update(type="socks", version="5")
        acc = (v.get("users") or [{}])[0]
        if acc.get("user"):
            o["username"], o["password"] = acc["user"], acc.get("pass", "")
    if tls:
        o["tls"] = tls
    if tr:
        o["transport"] = tr
    return o


def parse_subscription(text):
    """Текст подписки -> ([(outbound, имя)], сколько пропущено)."""
    text, nodes, skipped = text.strip(), {}, 0
    if text.startswith(("{", "[")):
        data = json.loads(text)
        for item in (data if isinstance(data, list) else [data]):
            found = False
            for ob in item.get("outbounds", []):
                if "protocol" in ob:                              # конфиг Xray
                    if found or ob["protocol"] in ("freedom", "blackhole", "dns", "loopback"):
                        continue
                    try:
                        o = _xray_node(ob)
                    except Exception as e:  # noqa: BLE001
                        skipped += 1
                        log.info("сервер пропущен (%s): %s", e, item.get("remarks"))
                        continue
                    found = True
                    nodes[json.dumps(o, sort_keys=True)] = (o, item.get("remarks") or ob.get("tag") or o["server"])
                elif ob.get("type") in ("vless", "vmess", "trojan", "shadowsocks", "hysteria", "hysteria2", "tuic",
                                        "socks"):                  # конфиг sing-box
                    o = dict(ob)
                    name = o.pop("tag", None) or o.get("server", "")
                    nodes[json.dumps(o, sort_keys=True)] = (o, name)
        return list(nodes.values()), skipped
    if "://" not in text:
        text = _b64(text)
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            o, name = parse_uri(line)
            nodes[json.dumps(o, sort_keys=True)] = (o, name)
        except Exception as e:  # noqa: BLE001
            skipped += 1
            # в самой ссылке ключи доступа: в лог только название
            log.info("сервер пропущен (%s): %s", e, unquote(line.partition("#")[2])[:60] or line.partition("://")[0])
    return list(nodes.values()), skipped


def fetch_subscription(url, hwid=None, device=None):
    """Скачивает подписку (формат ответа зависит от User-Agent, пробуются три). hwid и device (заголовки x-device-*) по
    желанию. -> ([(outbound, имя)], пропущено)."""
    last = ""
    for ua in ("Happ/2.7.0", "v2rayN/6.42", "sing-box/1.11.0"):
        headers = {"User-Agent": ua, "Accept": "*/*"}
        if hwid:
            headers["x-hwid"] = hwid
        headers.update(device or {})
        r = requests.get(url, headers=headers, timeout=30)
        r.raise_for_status()
        try:
            nodes, skipped = parse_subscription(r.text)
        except Exception as e:  # noqa: BLE001
            nodes, skipped = [], 0
            log.warning("%s: ответ не разобран: %s: %s", ua, type(e).__name__, e)
        if nodes:
            return nodes, skipped
        last = f"{ua}: HTTP {r.status_code}, {r.headers.get('content-type')}, начало: {' '.join(r.text[:200].split())!r}"
        log.warning("подписка без серверов (%s)", last)
    raise RuntimeError("серверов не найдено, " + last)
