from __future__ import annotations

import time
import urllib.error
import urllib.request
from dataclasses import dataclass

from sas_to_ths2.domain.models import MapSource, Scheme


@dataclass(frozen=True, slots=True)
class ProbeResult:
    ok: bool
    status: int | None
    content_type: str
    size: int
    elapsed_ms: int
    message: str


def probe_source(source: MapSource, *, zoom: int = 0, x: int | None = None, y: int | None = None, timeout: float = 8.0) -> ProbeResult:
    count = 1 << zoom
    x = count // 2 if x is None else x
    xyz_y = count // 2 if y is None else y
    tile_y = count - 1 - xyz_y if source.scheme == Scheme.TMS else xyz_y
    url = source.url_template.replace("{s}", source.subdomains[0] if source.subdomains else "")
    url = url.replace("{z}", str(zoom)).replace("{x}", str(x)).replace("{y}", str(tile_y))
    request = urllib.request.Request(url, headers={"User-Agent": "THS2-SAS-Converter/0.1", "Accept": "image/*,*/*;q=0.8", **source.headers})
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = response.read(2 * 1024 * 1024 + 1)
            status = response.status
            content_type = response.headers.get_content_type().lower()
    except urllib.error.HTTPError as exc:
        elapsed = round((time.perf_counter() - started) * 1000)
        return ProbeResult(False, exc.code, exc.headers.get_content_type() if exc.headers else "", 0, elapsed, f"Сервер вернул HTTP {exc.code}")
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        elapsed = round((time.perf_counter() - started) * 1000)
        return ProbeResult(False, None, "", 0, elapsed, f"Ошибка запроса: {exc}")
    elapsed = round((time.perf_counter() - started) * 1000)
    is_html = content_type in {"text/html", "application/xhtml+xml"} or data.lstrip().lower().startswith((b"<!doctype html", b"<html"))
    ok = 200 <= status < 300 and bool(data) and not is_html and len(data) <= 2 * 1024 * 1024
    message = "Тайл получен" if ok else ("Сервер вернул HTML вместо тайла" if is_html else "Ответ не похож на допустимый тайл")
    return ProbeResult(ok, status, content_type, len(data), elapsed, message)

