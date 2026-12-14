"""Загрузка .env без сторонних библиотек: строки KEY=VALUE, комментарии с #, значения в кавычках. Файл sbhub/.env (или путь в
SBHUB_ENV). Переменные, уже заданные в окружении, не перезаписываются."""
import os
from pathlib import Path


def load(path=None):
    """-> True, если файл найден и прочитан."""
    p = Path(path or os.environ.get("SBHUB_ENV") or Path(__file__).resolve().parent / ".env")
    try:
        text = p.read_text(encoding="utf-8")
    except OSError:
        return False
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if k.startswith("export "):
            k = k[7:].strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        elif " #" in v:
            v = v.split(" #")[0].rstrip()
        if k:
            os.environ.setdefault(k, v)
    return True
