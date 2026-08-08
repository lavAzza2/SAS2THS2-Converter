from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from sas_to_ths2.domain.models import AnalysisResult, MapSource


def validate_source(source: MapSource) -> None:
    from urllib.parse import urlsplit

    if not source.name.strip() or len(source.name.strip()) > 80:
        raise ValueError("Название должно содержать от 1 до 80 символов")
    if not 0 <= source.min_zoom <= source.max_zoom <= 24:
        raise ValueError("Допустимый диапазон масштабов: 0–24")
    for token in ("{z}", "{x}", "{y}"):
        if token not in source.url_template:
            raise ValueError(f"В URL-шаблоне отсутствует {token}")
    if "{s}" in source.url_template and not source.subdomains:
        raise ValueError("Для URL с {s} нужен хотя бы один поддомен")
    test_url = source.url_template.replace("{s}", source.subdomains[0] if source.subdomains else "a")
    test_url = test_url.replace("{z}", "0").replace("{x}", "0").replace("{y}", "0")
    parsed = urlsplit(test_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("URL должен содержать адрес сервера и схему HTTP/HTTPS")
    if len(source.headers) > 12:
        raise ValueError("Разрешено не более 12 HTTP-заголовков")
    header_name = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
    for name, value in source.headers.items():
        if not header_name.fullmatch(name) or not value or "\r" in value or "\n" in value or len(value) > 1024:
            raise ValueError(f"Недопустимый HTTP-заголовок: {name}")


def source_document(source: MapSource) -> dict[str, Any]:
    validate_source(source)
    return {
        "format": "ths2-online-map-source",
        "schemaVersion": 1,
        "source": {
            "name": source.name,
            "urlTemplate": source.url_template,
            "scheme": source.scheme.value,
            "minZoom": source.min_zoom,
            "maxZoom": source.max_zoom,
            "attribution": source.attribution,
            "role": source.role.value,
            "headers": dict(source.headers),
            "subdomains": list(source.subdomains),
            "enabled": source.enabled,
            "opacity": source.opacity,
            "layerOrder": source.layer_order,
        },
        "origin": {
            "type": "sasplanet-zmp",
            "guid": source.guid,
            "sourceName": source.source_name,
        },
    }


def safe_filename(name: str) -> str:
    clean = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(" .")
    clean = re.sub(r"\s+", " ", clean)[:120].strip()
    if clean.upper() in {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}:
        clean = "_" + clean
    return (clean or "map-source") + ".ths2-source.json"


def _available_path(folder: Path, filename: str, overwrite: bool) -> Path:
    target = folder / filename
    if overwrite or not target.exists():
        return target
    stem = filename.removesuffix(".ths2-source.json")
    for index in range(2, 10_000):
        candidate = folder / f"{stem} ({index}).ths2-source.json"
        if not candidate.exists():
            return candidate
    raise FileExistsError(f"Не удалось подобрать свободное имя для {filename}")


def export_result(result: AnalysisResult, destination: str | Path, *, overwrite: bool = False) -> Path:
    if not result.can_export or result.source is None:
        raise ValueError("Этот источник нельзя экспортировать без ручной настройки")
    validate_source(result.source)
    folder = Path(destination)
    folder.mkdir(parents=True, exist_ok=True)
    target = _available_path(folder, safe_filename(result.source.name), overwrite)
    target.write_text(json.dumps(source_document(result.source), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return target


def load_ths2_source(path: str | Path) -> dict[str, Any]:
    document = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if document.get("format") not in {"ths2-online-map-source", "ths2-map-source"}:
        raise ValueError("Это не описание онлайн-карты THS2")
    source = document.get("source")
    if not isinstance(source, dict):
        raise ValueError("В JSON отсутствует объект source")
    required = {"name", "urlTemplate", "scheme", "minZoom", "maxZoom"}
    if not required.issubset(source):
        raise ValueError("В source отсутствуют обязательные поля")
    if source["scheme"] not in {"XYZ", "TMS"}:
        raise ValueError("Неизвестная схема тайлов")
    return document
