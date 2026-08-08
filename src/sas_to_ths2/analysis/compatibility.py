from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit

from sas_to_ths2.domain.models import AnalysisResult, Issue, MapSource, Role, Scheme, Status
from sas_to_ths2.parsers.params import ParamsError, decode_sas_text, parse_headers, read_params
from sas_to_ths2.parsers.script import ScriptError, parse_script


def _integer(value: str, default: int, minimum: int = 0, maximum: int = 24) -> int:
    try:
        return min(max(int(value), minimum), maximum)
    except (TypeError, ValueError):
        return default


def _status(issues: list[Issue]) -> Status:
    rank = {Status.COMPATIBLE: 0, Status.WARNING: 1, Status.MANUAL: 2, Status.UNSUPPORTED: 3, Status.ERROR: 4}
    return max((issue.severity for issue in issues), key=rank.get, default=Status.COMPATIBLE)


def _normalize_direct_url(url: str) -> tuple[str, Scheme]:
    scheme = Scheme.TMS if re.search(r"\{-[yY]\}", url) else Scheme.XYZ
    normalized = re.sub(r"\{-[yY]\}", "{y}", url)
    for axis in "zxy":
        normalized = re.sub(r"\{" + axis + r"\}", "{" + axis + "}", normalized, flags=re.I)
    normalized = re.sub(r"\{s\}", "{s}", normalized, flags=re.I)
    return normalized, scheme


def _error(path: Path, code: str, message: str) -> AnalysisResult:
    return AnalysisResult(path, Status.ERROR, issues=(Issue(code, message, Status.ERROR),))


def analyze_description(selected: str | Path) -> AnalysisResult:
    path = Path(selected)
    zmp = path.parent if path.is_file() else path
    try:
        params = read_params(path)
    except ParamsError as exc:
        return _error(zmp, "params_error", str(exc))

    values = params.values
    issues: list[Issue] = []
    base_url = values.get("defurlbase", "").strip()
    name = (values.get("name_ru") or values.get("name") or values.get("nameincache") or zmp.stem).strip()
    if not base_url:
        return _error(zmp, "missing_url", "В params.txt отсутствует DefURLBase")

    lower_url = base_url.lower()
    if "{bbox}" in lower_url or lower_url.endswith("bbox=") or "service=wms" in lower_url:
        issues.append(Issue("wms_unsupported", "WMS пока не поддерживается", Status.UNSUPPORTED))

    projection = values.get("projection", "").strip()
    epsg = values.get("epsg", "").strip().upper().removeprefix("EPSG:")
    if epsg and epsg not in {"3857", "3785"}:
        issues.append(Issue("projection_unsupported", f"Проекция EPSG:{epsg} несовместима с THS2", Status.UNSUPPORTED))
    elif projection and projection != "1":
        issues.append(Issue("projection_unsupported", f"Проекция SAS projection={projection} несовместима с THS2", Status.UNSUPPORTED))
    elif not projection and not epsg:
        issues.append(Issue("projection_missing", "Проекция не указана; предполагается Web Mercator", Status.WARNING))

    script_path = zmp / "GetUrlScript.txt"
    transforms = ()
    if script_path.is_file():
        try:
            script_text, _ = decode_sas_text(script_path.read_bytes())
            parsed = parse_script(script_text, base_url)
            template, scheme, transforms = parsed.template, parsed.scheme, parsed.transforms
        except (OSError, ScriptError) as exc:
            code = exc.code if isinstance(exc, ScriptError) else "script_read_error"
            issues.append(Issue(code, f"GetUrlScript.txt отклонён: {exc}", Status.UNSUPPORTED))
            template, scheme = base_url, Scheme.XYZ
    else:
        template, scheme = _normalize_direct_url(base_url)

    if transforms:
        details = ", ".join(f"{item.axis} {item.operation} {item.value}" for item in transforms)
        issues.append(Issue(
            "coordinate_transform_not_representable",
            f"Скрипт безопасно распознан ({details}), но мобильный формат THS2 v1 пока не умеет вычисляемые координаты",
            Status.MANUAL,
        ))

    for token in ("{z}", "{x}", "{y}"):
        if token not in template and not any(item.axis == token[1] for item in transforms):
            issues.append(Issue("url_token_missing", f"В URL-шаблоне отсутствует {token}", Status.MANUAL))

    parsed_url = urlsplit(template.replace("{s}", "a").replace("{z}", "0").replace("{x}", "0").replace("{y}", "0"))
    if parsed_url.scheme not in {"http", "https"} or not parsed_url.hostname:
        issues.append(Issue("url_invalid", "URL должен содержать адрес сервера и схему HTTP/HTTPS", Status.ERROR))
    elif parsed_url.scheme == "http":
        issues.append(Issue("http_unencrypted", "Источник использует незашифрованный HTTP", Status.WARNING))

    subdomains = [item for item in re.split(r"[,;\s]+", values.get("servernames", "")) if item]
    if "{s}" in template and not subdomains:
        issues.append(Issue("subdomains_missing", "URL использует {s}, но ServerNames не задан", Status.MANUAL))

    headers, header_warnings = parse_headers(values.get("requesthead", ""))
    issues.extend(Issue("header_parse_warning", message, Status.WARNING) for message in header_warnings)
    license_text = values.get("license", "").strip()
    if not license_text:
        issues.append(Issue("license_missing", "Лицензия не указана; проверь права на использование источника", Status.WARNING))
    legal_haystack = f"{name} {base_url}".lower()
    if any(provider in legal_haystack for provider in ("google", "yandex", "яндекс")):
        issues.append(Issue("restricted_provider", "Условия поставщика могут запрещать стороннее использование; юридический статус не подтверждён", Status.WARNING))

    role = Role.OVERLAY if values.get("aslayer", "").strip().lower() in {"1", "true", "yes"} else Role.BASE
    source = MapSource(
        name=name or "SAS.Planet source",
        url_template=template,
        scheme=scheme,
        min_zoom=_integer(values.get("minzoom", ""), 0),
        max_zoom=_integer(values.get("maxzoom", ""), 19),
        attribution=license_text,
        role=role,
        headers=headers,
        subdomains=subdomains,
        enabled=role == Role.BASE,
        opacity=1.0,
        layer_order=max(_integer(values.get("layerzorder", ""), 0, 0, 2**31 - 1), 0),
        guid=values.get("guid") or None,
        source_name=zmp.name,
        group=values.get("parentsubmenu_ru") or values.get("parentsubmenu", ""),
        content_type=values.get("contenttype") or values.get("defaultcontenttype", ""),
        extension=values.get("ext", ""),
        transforms=transforms,
    )
    return AnalysisResult(zmp, _status(issues), source, tuple(issues))


def scan_sas_maps(root: str | Path, *, should_cancel=None) -> list[AnalysisResult]:
    base = Path(root)
    if base.is_dir() and base.suffix.lower() == ".zmp":
        return [analyze_description(base)]
    if not base.is_dir():
        return [_error(base, "scan_path_missing", f"Каталог не найден: {base}")]
    folders = sorted((item for item in base.rglob("*.zmp") if item.is_dir()), key=lambda item: str(item).lower())
    results: list[AnalysisResult] = []
    for folder in folders:
        if should_cancel is not None and should_cancel():
            break
        results.append(analyze_description(folder))
    return results
