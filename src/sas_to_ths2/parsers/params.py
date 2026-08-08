from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


class ParamsError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class ParamsDocument:
    path: Path
    values: dict[str, str]
    encoding: str

    def get(self, key: str, default: str = "") -> str:
        return self.values.get(key.lower(), default)


def decode_sas_text(data: bytes) -> tuple[str, str]:
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig"), "utf-8-sig"
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return data.decode("cp1251"), "windows-1251"


def parse_params_text(text: str, path: Path = Path("params.txt")) -> ParamsDocument:
    values: dict[str, str] = {}
    last_key: str | None = None
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip("\ufeff").rstrip()
        stripped = line.lstrip()
        if not stripped or stripped.startswith(";") or (stripped.startswith("[") and stripped.endswith("]")):
            continue
        if "=" in line:
            key, value = line.split("=", 1)
            key = key.strip().lower()
            if not key:
                raise ParamsError(f"Пустое имя параметра в строке {number}")
            values[key] = value.strip().strip('"')
            last_key = key
        elif last_key == "requesthead":
            values[last_key] += line.strip()
        else:
            last_key = None
    if not values:
        raise ParamsError("В params.txt не найдены параметры")
    return ParamsDocument(path, values, "text")


def read_params(path: str | Path) -> ParamsDocument:
    selected = Path(path)
    params_path = selected if selected.is_file() else selected / "params.txt"
    if not params_path.is_file():
        raise ParamsError(f"Не найден params.txt: {params_path}")
    try:
        text, encoding = decode_sas_text(params_path.read_bytes())
    except OSError as exc:
        raise ParamsError(f"Не удалось прочитать params.txt: {exc}") from exc
    parsed = parse_params_text(text, params_path)
    return ParamsDocument(parsed.path, parsed.values, encoding)


def parse_headers(raw: str) -> tuple[dict[str, str], list[str]]:
    import re

    if not raw.strip():
        return {}, []
    header_name = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
    normalized = raw.replace("\\r\\n", "\n").replace("\\n", "\n").replace("\r\n", "\n")
    headers: dict[str, str] = {}
    warnings: list[str] = []
    for line in normalized.split("\n"):
        if not line.strip():
            continue
        if ":" not in line:
            warnings.append(f"Не удалось разобрать заголовок: {line[:60]}")
            continue
        name, value = line.split(":", 1)
        name, value = name.strip(), value.strip()
        if not header_name.fullmatch(name) or not value or "\r" in value or "\n" in value:
            warnings.append(f"Недопустимый HTTP-заголовок: {name or '(без имени)'}")
            continue
        headers[name] = value
    return headers, warnings

