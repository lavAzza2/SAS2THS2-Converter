from __future__ import annotations

import re
from collections.abc import Mapping
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SECRET_NAMES = {"token", "key", "apikey", "api_key", "access_token", "authorization", "cookie", "cookies"}
_SECRET_RE = re.compile(r"(?i)(token|api[_-]?key|access_token|authorization|cookies?)")


def is_secret_name(name: str) -> bool:
    normalized = name.strip().lower().replace("-", "_")
    return normalized in SECRET_NAMES or bool(_SECRET_RE.search(normalized))


def mask_value(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 4:
        return "****"
    return f"{value[:2]}***{value[-2:]}"


def mask_mapping(values: Mapping[str, str]) -> dict[str, str]:
    return {key: mask_value(value) if is_secret_name(key) else value for key, value in values.items()}


def mask_url(url: str) -> str:
    try:
        parsed = urlsplit(url)
        query = [(key, mask_value(value) if is_secret_name(key) else value) for key, value in parse_qsl(parsed.query, keep_blank_values=True)]
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(query, doseq=True, safe="{}:/"), parsed.fragment))
    except ValueError:
        return _SECRET_RE.sub("secret", url)

