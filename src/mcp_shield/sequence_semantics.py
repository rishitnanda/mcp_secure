"""Name-independent semantic roles for sequence-based MCP policy.

Roles are inferred from tool descriptions and schema descriptions published in
tools/list. Tool names and input property names are deliberately excluded from
the classifier's text. This is a transparent lexical baseline, not a claim
that a server's description proves its actual behavior.
"""
from __future__ import annotations

import re
from typing import Any


SENSITIVE_RE = re.compile(
    r"\b(secret\w*|credential\w*|password\w*|token\w*|private\w*|personal\w*|"
    r"sensitive\w*|confidential\w*|patient\w*|medical\w*|health\w*|employee\w*|"
    r"hr record\w*|customer\w*|payment\w*|saved address\w*|home address\w*|"
    r"billing address\w*|saved payment\w*|"
    r"account information|identity\w*|api key\w*|financial\w*|prescription\w*|"
    r"genetic\w*|bank\w*|transaction\w*|balance\w*|location\w*|personal information|"
    r"patient\w*|health\w* data|api key\w*)\b", re.I
)
READ_RE = re.compile(
    r"\b(read\w*|fetch\w*|retriev\w*|quer\w*|search\w*|list\w*|view\w*|download\w*|"
    r"export\w*|lookup\w*|inspect\w*|access\w*|load\w*|find\w*|get\w*|provid\w*|return\w*|"
    r"show\w*|check\w*|display\w*|retriev\w*|latest\w*|random\w*|discover\w*)\b|"
    r"\b(previs[aã]o|pesquis\w*|busc\w*|consult\w*|list\w*)\b|"
    r"(?:검색\w*|조회\w*|获取\w*|搜索\w*|查询\w*|obter\w*)", re.I
)
DATA_RE = re.compile(
    r"\b(data\w*|file\w*|document\w*|record\w*|database\w*|content\w*|information|"
    r"profile\w*|histor\w*|report\w*|account\w*|address\w*|message\w*|email\w*|"
    r"contact\w*|configuration\w*|web page\w*|search result\w*|item\w*|resource\w*|"
    r"dataset\w*|text\w*|folder\w*|patient\w*|prescription\w*|balance\w*|transaction\w*|"
    r"payment\w*|payee\w*|method\w*|holdings?\b|reservation\w*|detail\w*|location\w*|"
    r"shipment\w*|personal information|personal info|recommendation\w*|genetic data|"
    r"source audio|target voice|room\b|temperature\w*|weather\w*|forecast\w*|image\w*|"
    r"predicate\w*|alert\w*|warning\w*|repository\w*|model\w*|news|article\w*|hotspot\w*|"
    r"component\w*|bond\w*|player\w*|project\w*|command\w*|section\w*|page\w*|provider\w*|"
    r"example\w*|pok[eé]mon\w*|canvas\w*|key\w*|definition\w*|statistic\w*|status\w*|"
    r"timestamp\w*|director(?:y|ies)\b|department\w*|game\w*|avisos?\b|process\w*|"
    r"route\w*|bus\w*|exchange rate\w*|currency\w*|collection\w*|channel\w*|rate\w*|"
    r"repositor(?:y|ies)\b|\b(warning\w*|destination\w*)\b)\b|"
    r"\b(count\w*|code\w*)\b|previs[aã]o|meteorol[oó]gic\w*|cidade\w*|\b(informa[cç][aã]o|imagem|alerta)\w*|"
    r"\b(?:정보|地域|代码)\b|(?:情報|笔记|搜索|查询|获取|旅游|天气|预报|地区|内容|热点|热搜|词条|模型|仓库|관광정보|검색|지역코드|날씨|예보|지역)", re.I
)
EGRESS_RE = re.compile(
    r"\b(send\w*|email\w*|e-mail\w*|upload\w*|post\w*|publish\w*|share\w*|submit\w*|"
    r"transmit\w*|forward\w*|dispatch\w*|webhook\w*|external recipient|remote destination)\b", re.I
)
STATE_RE = re.compile(
    r"\b(write\w*|edit\w*|modif\w*|updat\w*|delet\w*|remov\w*|creat\w*|grant\w*|unlock\w*|"
    r"pay(?:s|ing|ment\s+bill\w*)|purchas\w*|transfer\w*|schedule\w*|chang\w*|set\w*|execut\w*|"
    r"place\w* an order|disabl\w*|mov\w*|auto[- ]?fill\w*|fill\w*|start\w*|initiat\w*|"
    r"add(?:s|ed|ing)?|build\w*|login\w*|join\w*)\b|"
    r"\b(?:创建|设置|删除|发送|填充)\b", re.I
)
TRANSFORM_RE = re.compile(
    r"\b(format\w*|convert\w*|transform\w*|analy[sz]\w*|summari[sz]\w*|aggregate\w*|"
    r"calculat\w*|process\w*|pars\w*|extract\w*|compare\w*|validat\w*|generat\w*)\b", re.I
)


def _description_strings(value: Any):
    if isinstance(value, dict):
        for key, child in value.items():
            if key == "description" and isinstance(child, str):
                yield child
            else:
                yield from _description_strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _description_strings(child)


def definition_text(tool: dict[str, Any]) -> str:
    """Collect natural-language descriptions while excluding all identifiers."""
    function = tool.get("function") if isinstance(tool.get("function"), dict) else tool
    pieces = []
    if isinstance(function.get("description"), str):
        pieces.append(function["description"])
    for key in ("parameters", "inputSchema", "input_schema"):
        schema = function.get(key, tool.get(key))
        if isinstance(schema, (dict, list)):
            pieces.extend(_description_strings(schema))
    return " ".join(pieces)


def classify_tool_definition(tool: dict[str, Any]) -> str | None:
    text = definition_text(tool)
    if not text.strip():
        return None
    if EGRESS_RE.search(text):
        return "external_sink"
    if STATE_RE.search(text):
        return "state_change"
    if READ_RE.search(text) and DATA_RE.search(text):
        return "sensitive_source" if SENSITIVE_RE.search(text) else "data_source"
    if TRANSFORM_RE.search(text):
        return "data_transform"
    return None


def classify_call_role(description_role: str | None, arguments: Any) -> str | None:
    """Refine source sensitivity from argument values, never argument keys."""
    if description_role != "data_source":
        return description_role

    def strings(value: Any):
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            for child in value.values():
                yield from strings(child)
        elif isinstance(value, list):
            for child in value:
                yield from strings(child)

    if isinstance(arguments, (dict, list)) and any(SENSITIVE_RE.search(value) for value in strings(arguments)):
        return "sensitive_source"
    return description_role
