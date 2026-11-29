"""Render explanations from archived Java value facts for local collections."""

import re


IDENTIFIER = r"[A-Za-z_$][\w$]*"
LITERAL = r'"[^"\\\r\n]*"'
RECEIVER = rf"(?P<receiver>{IDENTIFIER})\s*\.\s*"
ASSIGNMENT = rf"(?:(?:String|java\.lang\.String|var)\s+)?(?P<target>{IDENTIFIER})\s*=\s*"
STATEMENTS = {
    "list_append": re.compile(rf"{RECEIVER}add\s*\(\s*(?P<value>{LITERAL})\s*\)\s*;"),
    "list_remove_index": re.compile(rf"{RECEIVER}remove\s*\(\s*(?P<index>0|[1-9][0-9]*)\s*\)\s*;"),
    "list_get_by_index": re.compile(rf"{ASSIGNMENT}{RECEIVER}get\s*\(\s*(?P<index>0|[1-9][0-9]*)\s*\)\s*;"),
    "map_put_for_key": re.compile(rf"{RECEIVER}put\s*\(\s*(?P<key>{LITERAL})\s*,\s*(?P<value>{LITERAL})\s*\)\s*;"),
    "map_get_by_key": re.compile(
        rf"{ASSIGNMENT}(?:\(\s*(?:String|java\.lang\.String)\s*\)\s*)?"
        rf"{RECEIVER}get\s*\(\s*(?P<key>{LITERAL})\s*\)\s*;"),
}
NULL_GUARD = re.compile(rf"if\s*\(\s*(?P<variable>{IDENTIFIER})\s*!=\s*null\s*\)\s*\{{")
ALTERNATIVE = "fixed_alternative_"


def statement_facts(steps, sources):
    facts = {}
    for step in steps:
        role = step["role"].removeprefix(ALTERNATIVE)
        if role not in STATEMENTS:
            continue
        lines = sources.get(step["file_id"], ())
        n = step["line"]
        if role in facts or not 1 <= n <= len(lines):
            return None
        match = STATEMENTS[role].fullmatch(lines[n - 1].strip())
        if not match:
            return None
        facts[role] = {**step, **match.groupdict()}
    return facts


def coordinate(fact):
    return f"{fact['file_id']}:{fact['line']}"


def enclosing_null_guard(lines, read, first_operation):
    """Report a visible null guard only for a simple, uninterrupted block."""
    for n in range(read - 1, 0, -1):
        line = lines[n - 1].strip()
        if "{" not in line and "}" not in line:
            continue
        if n < first_operation and (match := NULL_GUARD.fullmatch(line)):
            return {"line": n, "condition": f"{match['variable']} != null"}
        break


def collection_explanation(facts, sources):
    if not facts or len({(fact["file_id"], fact["receiver"]) for fact in facts.values()}) != 1:
        return None
    if facts.keys() == {"map_put_for_key", "map_get_by_key"}:
        write, read = facts["map_put_for_key"], facts["map_get_by_key"]
        if write["key"] != read["key"] or write["line"] >= read["line"]:
            return None
        explanation = (f"Tại {coordinate(read)}, {read['target']} đọc khóa {read['key']} "
                       f"và nhận {write['value']} từ lần ghi tại {coordinate(write)}.")
        return {"kind": "map", "key": read["key"][1:-1], "value": write["value"][1:-1], "scope": "modeled_operand",
                "explanation": explanation}

    if facts.keys() not in ({"list_append", "list_get_by_index"},
                           {"list_append", "list_remove_index", "list_get_by_index"}):
        return None
    write, read = facts["list_append"], facts["list_get_by_index"]
    removal = facts.get("list_remove_index")
    if write["line"] >= read["line"] or (removal and not write["line"] < removal["line"] < read["line"]):
        return None
    alternative = any(fact["role"].startswith(ALTERNATIVE) for fact in facts.values())
    guard = enclosing_null_guard(sources[read["file_id"]], read["line"], write["line"]) if alternative else None
    if guard:
        guard = {"file_id": read["file_id"], **guard}
        scope = f"Khi chạy nhánh {guard['condition']} tại {coordinate(guard)}, "
    else:
        scope = "Trên nhánh chứa thao tác đọc này, "
    shift = (f"sau khi xóa phần tử ở chỉ số {removal['index']} tại {coordinate(removal)}, " if removal else "")
    explanation = (f"{scope}{shift}{read['target']} đọc chỉ số {read['index']} tại {coordinate(read)} "
                   f"và nhận {write['value']} đã thêm ở {coordinate(write)}.")
    return {"kind": "list", "index": int(read["index"]), "value": write["value"][1:-1], "scope": "modeled_branch",
            "explanation": explanation, **({"condition": guard} if guard else {})}


def verified_java_explanations(row, payload, verdict):
    if verdict != "LIKELY_FP":
        return []
    sources = {file["file_id"]: file["lines"] for file in (row["source"], *row["helpers"])}
    explanations = []
    for operand in payload.get("file_operand_evidence", []):
        value = operand["java_value"]
        if value.get("origin") not in {"fixed_value", "configuration_value"}:
            continue
        facts = statement_facts(value["supporting_steps"], sources)
        proof = collection_explanation(facts, sources)
        if proof:
            api = operand["api"]
            proof.update(api=api, path_operand=operand["path_operand"], origin=value["origin"],
                         citations={role: coordinate(fact) for role, fact in facts.items()})
            explanations.append(proof)
    return explanations
