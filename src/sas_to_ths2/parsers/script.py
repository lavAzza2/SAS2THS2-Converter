from __future__ import annotations

import re
from dataclasses import dataclass

from sas_to_ths2.domain.models import CoordinateTransform, Scheme


class ScriptError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class ScriptResult:
    template: str
    scheme: Scheme
    transforms: tuple[CoordinateTransform, ...] = ()


_FORBIDDEN = re.compile(
    r"(?i)\b(downloader|dohttprequest|random|now|time|date|regexp|regexpreplacematchsubstr|"
    r"scriptbuffer|cookie|authorization|oauth|md5|sha\w*|assigned)\b"
)
_COMMENT_BLOCK = re.compile(r"\(\*.*?\*\)|\{.*?\}", re.S)
_COMMENT_LINE = re.compile(r"//[^\r\n]*")


def _split_concat(expression: str) -> list[str]:
    parts: list[str] = []
    start = 0
    quoted = False
    depth = 0
    index = 0
    while index < len(expression):
        char = expression[index]
        if char == "'":
            if quoted and index + 1 < len(expression) and expression[index + 1] == "'":
                index += 2
                continue
            quoted = not quoted
        elif not quoted:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth < 0:
                    raise ScriptError("script_syntax", "Несбалансированные скобки")
            elif char == "+" and depth == 0:
                parts.append(expression[start:index].strip())
                start = index + 1
        index += 1
    if quoted or depth:
        raise ScriptError("script_syntax", "Незавершённая строка или скобка")
    parts.append(expression[start:].strip())
    return parts


def _coordinate(term: str) -> tuple[str, Scheme, CoordinateTransform | None]:
    compact = re.sub(r"\s+", "", term).lower()
    if compact in {"getx", "gety", "getz", "getz-1"}:
        if compact == "getz-1":
            # SAS.Planet traditionally numbers GetZ one level above XYZ zoom.
            return "{z}", Scheme.XYZ, None
        return "{" + compact[-1] + "}", Scheme.XYZ, None
    match = re.fullmatch(r"get([xyz])div([1-9]\d*)", compact)
    if match:
        axis, value = match.group(1), int(match.group(2))
        return "{" + f"{axis}_div_{value}" + "}", Scheme.XYZ, CoordinateTransform(axis, "div", value)
    inverse_patterns = {
        "(1shlgetz)-1-gety", "(1shl(getz))-1-gety", "(1<<getz)-1-gety",
        "(power(2,getz))-1-gety",
    }
    if compact in inverse_patterns:
        return "{y}", Scheme.TMS, None
    raise ScriptError("script_expression_unsupported", f"Неподдерживаемое выражение координаты: {term}")


def parse_script(text: str, base_url: str) -> ScriptResult:
    forbidden = _FORBIDDEN.search(text)
    if forbidden:
        raise ScriptError("script_forbidden", f"Запрещённая конструкция: {forbidden.group(1)}")
    clean = _COMMENT_LINE.sub("", _COMMENT_BLOCK.sub("", text)).strip()
    if re.search(r"(?i)\b(for|while|repeat|if|case|function|procedure|uses|unit)\b", clean):
        raise ScriptError("script_control_flow", "Циклы, ветвления и пользовательские функции не поддерживаются")
    assignments = re.findall(r"(?is)\bresulturl\s*:=\s*(.*?);", clean)
    if len(assignments) != 1:
        raise ScriptError("script_result_count", "Ожидалось ровно одно присваивание ResultURL")
    residue = re.sub(r"(?is)\bresulturl\s*:=\s*.*?;", "", clean)
    residue = re.sub(r"(?i)\b(begin|end)\b|[.;\s]", "", residue)
    if residue:
        raise ScriptError("script_extra_code", "Скрипт содержит дополнительные операторы")

    output: list[str] = []
    scheme = Scheme.XYZ
    transforms: list[CoordinateTransform] = []
    for part in _split_concat(assignments[0]):
        if re.fullmatch(r"(?i)geturlbase", part):
            output.append(base_url)
            continue
        literal = re.fullmatch(r"'(.*)'", part, re.S)
        if literal:
            output.append(literal.group(1).replace("''", "'"))
            continue
        int_call = re.fullmatch(r"(?is)inttostr\s*\((.*)\)", part)
        if int_call:
            token, part_scheme, transform = _coordinate(int_call.group(1))
            output.append(token)
            if part_scheme == Scheme.TMS:
                scheme = Scheme.TMS
            if transform:
                transforms.append(transform)
            continue
        server = re.fullmatch(r"(?i)(getservername|servername)", part)
        if server:
            output.append("{s}")
            continue
        raise ScriptError("script_term_unsupported", f"Неподдерживаемая часть выражения: {part}")
    template = "".join(output)
    for token in ("{z}", "{x}", "{y}"):
        if token not in template and not any(t.axis == token[1] for t in transforms):
            raise ScriptError("script_missing_coordinate", f"В ResultURL отсутствует {token}")
    return ScriptResult(template, scheme, tuple(transforms))
