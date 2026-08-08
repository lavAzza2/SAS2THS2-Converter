from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sas_to_ths2.analysis import analyze_description, scan_sas_maps
from sas_to_ths2.domain.models import STATUS_RU
from sas_to_ths2.export import export_result


def _results(path: str) -> list:
    selected = Path(path)
    if selected.is_file() or selected.suffix.lower() == ".zmp":
        return [analyze_description(selected)]
    return scan_sas_maps(selected)


def command_analyze(args: argparse.Namespace) -> int:
    results = _results(args.path)
    if args.json:
        print(json.dumps([result.as_dict() for result in results], ensure_ascii=False, indent=2))
    else:
        for result in results:
            name = result.source.name if result.source else result.path.name
            print(f"{STATUS_RU[result.status]}\t{name}\t{result.path}")
            for issue in result.issues:
                print(f"  [{issue.code}] {issue.message}")
        print(f"Проверено: {len(results)}, доступно для экспорта: {sum(item.can_export for item in results)}")
    return 0 if all(result.can_export for result in results) else 2


def command_export(args: argparse.Namespace) -> int:
    results = _results(args.path)
    exported: list[Path] = []
    for result in results:
        if result.can_export:
            exported.append(export_result(result, args.output, overwrite=args.overwrite))
        elif not args.skip_unsupported:
            print(f"Пропущено: {result.path} — {STATUS_RU[result.status]}", file=sys.stderr)
    for path in exported:
        print(path)
    return 0 if exported else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sas-to-ths2", description="Безопасный конвертер SAS.Planet -> THS2")
    subparsers = parser.add_subparsers(dest="command", required=True)
    analyze = subparsers.add_parser("analyze", help="проанализировать .zmp или каталог sas.maps")
    analyze.add_argument("path")
    analyze.add_argument("--json", action="store_true", help="машиночитаемый отчёт без секретов")
    analyze.set_defaults(handler=command_analyze)
    export = subparsers.add_parser("export", help="экспортировать совместимые источники")
    export.add_argument("path")
    export.add_argument("-o", "--output", required=True)
    export.add_argument("--overwrite", action="store_true")
    export.add_argument("--skip-unsupported", action="store_true")
    export.set_defaults(handler=command_export)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
