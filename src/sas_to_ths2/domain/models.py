from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import StrEnum
from pathlib import Path
from typing import Any


class Status(StrEnum):
    COMPATIBLE = "compatible"
    WARNING = "warning"
    MANUAL = "manual"
    UNSUPPORTED = "unsupported"
    ERROR = "error"


STATUS_RU = {
    Status.COMPATIBLE: "Совместимо",
    Status.WARNING: "Совместимо с предупреждениями",
    Status.MANUAL: "Требует ручной настройки",
    Status.UNSUPPORTED: "Не поддерживается",
    Status.ERROR: "Ошибка описания",
}


class Scheme(StrEnum):
    XYZ = "XYZ"
    TMS = "TMS"


class Role(StrEnum):
    BASE = "BASE"
    OVERLAY = "OVERLAY"


@dataclass(frozen=True, slots=True)
class Issue:
    code: str
    message: str
    severity: Status = Status.WARNING

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message, "severity": self.severity.value}


@dataclass(frozen=True, slots=True)
class CoordinateTransform:
    axis: str
    operation: str
    value: int


@dataclass(frozen=True, slots=True)
class MapSource:
    name: str
    url_template: str
    scheme: Scheme = Scheme.XYZ
    min_zoom: int = 0
    max_zoom: int = 19
    attribution: str = ""
    role: Role = Role.BASE
    headers: dict[str, str] = field(default_factory=dict)
    subdomains: list[str] = field(default_factory=list)
    enabled: bool = True
    opacity: float = 1.0
    layer_order: int = 0
    guid: str | None = None
    source_name: str = ""
    group: str = ""
    content_type: str = ""
    extension: str = ""
    transforms: tuple[CoordinateTransform, ...] = ()

    def edited(self, **changes: Any) -> "MapSource":
        return replace(self, **changes)


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    path: Path
    status: Status
    source: MapSource | None = None
    issues: tuple[Issue, ...] = ()

    @property
    def can_export(self) -> bool:
        return self.source is not None and self.status in {Status.COMPATIBLE, Status.WARNING}

    def as_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        from sas_to_ths2.security import mask_mapping, mask_url

        source = None
        if self.source:
            headers = self.source.headers if include_secrets else mask_mapping(self.source.headers)
            url = self.source.url_template if include_secrets else mask_url(self.source.url_template)
            source = {
                "name": self.source.name,
                "urlTemplate": url,
                "scheme": self.source.scheme.value,
                "minZoom": self.source.min_zoom,
                "maxZoom": self.source.max_zoom,
                "attribution": self.source.attribution,
                "role": self.source.role.value,
                "headers": headers,
                "subdomains": self.source.subdomains,
                "enabled": self.source.enabled,
                "opacity": self.source.opacity,
                "layerOrder": self.source.layer_order,
            }
        return {
            "path": str(self.path),
            "status": self.status.value,
            "statusText": STATUS_RU[self.status],
            "canExport": self.can_export,
            "issues": [issue.as_dict() for issue in self.issues],
            "source": source,
        }

