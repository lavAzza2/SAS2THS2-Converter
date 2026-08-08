from __future__ import annotations

import json
from pathlib import Path

import pytest

from sas_to_ths2.analysis import analyze_description, scan_sas_maps
from sas_to_ths2.domain.models import Status
from sas_to_ths2.export import export_result, load_ths2_source
from sas_to_ths2.parsers.params import read_params
from sas_to_ths2.parsers.script import ScriptError, parse_script
from sas_to_ths2.security import mask_mapping, mask_url

FIXTURES = Path(__file__).parent / "fixtures"


def write_zmp(folder: Path, params: str, script: str | None = None, encoding: str = "utf-8") -> Path:
    folder.mkdir(parents=True)
    (folder / "params.txt").write_bytes(params.encode(encoding))
    if script is not None:
        (folder / "GetUrlScript.txt").write_text(script, encoding="utf-8")
    return folder


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "cp1251"])
def test_reads_supported_encodings(tmp_path: Path, encoding: str) -> None:
    zmp = write_zmp(tmp_path / f"{encoding}.zmp", "[PARAMS]\nname=Русская карта\nDefURLBase=https://e.invalid/{z}/{x}/{y}\n", encoding=encoding)
    assert read_params(zmp).get("NAME") == "Русская карта"


def test_direct_xyz_subdomains_and_headers() -> None:
    result = analyze_description(FIXTURES / "direct_xyz.zmp")
    assert result.status == Status.COMPATIBLE
    assert result.source is not None
    assert result.source.subdomains == ["a", "b", "c"]
    assert result.source.headers == {"Referer": "https://example.invalid/", "X-Test": "fixture"}


def test_direct_tms(tmp_path: Path) -> None:
    zmp = write_zmp(tmp_path / "tms.zmp", "name=TMS\nDefURLBase=https://e.invalid/{z}/{x}/{-y}.png\nprojection=1\nLicense=test")
    result = analyze_description(zmp)
    assert result.can_export and result.source is not None
    assert result.source.scheme.value == "TMS"
    assert result.source.url_template.endswith("/{y}.png")


def test_getz_minus_one_and_xy_swap() -> None:
    result = analyze_description(FIXTURES / "script_swap.zmp")
    assert result.can_export
    assert result.source is not None
    assert result.source.url_template == "https://tiles.example.invalid/{z}/{y}/{x}.png?style=test"


def test_div_1024_is_recognized_without_execution() -> None:
    parsed = parse_script(
        "begin ResultURL := GetURLBase+'z'+IntToStr(GetZ-1)+'/'+IntToStr(GetX div 1024)+'/x'+IntToStr(GetX)+'/'+IntToStr(GetY div 1024)+'/y'+IntToStr(GetY)+'.jpg'; end.",
        "https://e.invalid/",
    )
    assert [(item.axis, item.operation, item.value) for item in parsed.transforms] == [("x", "div", 1024), ("y", "div", 1024)]


def test_wms_and_projection_are_unsupported(tmp_path: Path) -> None:
    zmp = write_zmp(tmp_path / "wms.zmp", "name=WMS\nDefURLBase=https://e.invalid/?service=WMS&bbox={bbox}\nEPSG=3395")
    result = analyze_description(zmp)
    assert result.status == Status.UNSUPPORTED
    assert {issue.code for issue in result.issues} >= {"wms_unsupported", "projection_unsupported"}


def test_network_script_is_rejected() -> None:
    result = analyze_description(FIXTURES / "unsafe.zmp")
    assert result.status == Status.UNSUPPORTED
    assert "script_forbidden" in {issue.code for issue in result.issues}
    with pytest.raises(ScriptError):
        parse_script("begin Downloader.DoHttpRequest('x'); ResultURL:='x'; end.", "")


def test_secrets_are_masked() -> None:
    assert mask_mapping({"Authorization": "Bearer abcdef", "Referer": "ok"}) == {"Authorization": "Be***ef", "Referer": "ok"}
    masked = mask_url("https://e.invalid/tile?apikey=supersecret&style=map")
    assert "supersecret" not in masked and "style=map" in masked


def test_export_round_trip_mobile_format(tmp_path: Path) -> None:
    result = analyze_description(FIXTURES / "direct_xyz.zmp")
    target = export_result(result, tmp_path)
    document = load_ths2_source(target)
    assert document["format"] == "ths2-online-map-source"
    assert document["schemaVersion"] == 1
    assert document["source"]["role"] == "BASE"
    assert json.loads(target.read_text(encoding="utf-8"))["source"]["headers"]["Referer"]


def test_batch_scan_keeps_broken_folder(tmp_path: Path) -> None:
    write_zmp(tmp_path / "good.zmp", "name=Good\nDefURLBase=https://e.invalid/{z}/{x}/{y}\nprojection=1\nLicense=test")
    (tmp_path / "broken.zmp").mkdir()
    results = scan_sas_maps(tmp_path)
    assert len(results) == 2
    assert {result.status for result in results} == {Status.COMPATIBLE, Status.ERROR}


def test_batch_scan_can_be_cancelled(tmp_path: Path) -> None:
    for index in range(3):
        write_zmp(tmp_path / f"{index}.zmp", f"name={index}\nDefURLBase=https://e.invalid/{{z}}/{{x}}/{{y}}\nprojection=1\nLicense=test")
    calls = 0

    def cancelled() -> bool:
        nonlocal calls
        calls += 1
        return calls > 1

    assert len(scan_sas_maps(tmp_path, should_cancel=cancelled)) == 1
