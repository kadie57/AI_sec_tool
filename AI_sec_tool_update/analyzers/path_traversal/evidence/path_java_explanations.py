"""Render scoped explanations from saved Java facts and candidate Joern routes."""

import re

from .path_citation_audit import (
    FACTORY_TARGETS, FIXED_ORIGINS, fixed_operand_check, location, positive_checks, unknown_checks,
)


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
STRING_DEFINITION = re.compile(rf'{ASSIGNMENT}(?P<value>{LITERAL})\s*;')
STRING_INDEX = re.compile(
    rf'(?:(?:char|var)\s+)?(?P<target>{IDENTIFIER})\s*=\s*(?P<text>{IDENTIFIER})'
    r'\.charAt\(\s*(?P<index>0|[1-9][0-9]{0,9})\s*\)\s*;')
SWITCH_HEADER = re.compile(rf'switch\s*\(\s*(?P<target>{IDENTIFIER})\s*\)\s*\{{')
CHAR_CASE = re.compile(r"case\s+'(?P<value>[^\r\n'\\])'\s*:")
RETURN_LOCAL = re.compile(rf'return\s+(?P<target>{IDENTIFIER})\s*;')
SINGLE_ARGUMENT_CALL = re.compile(
    rf'{ASSIGNMENT}(?P<receiver>{IDENTIFIER})\.(?P<method>{IDENTIFIER})\(\s*(?P<argument>{IDENTIFIER})\s*\)\s*;')
HELPER_ASSIGNMENT = re.compile(
    rf'{ASSIGNMENT}{IDENTIFIER}\.(?P<method>{IDENTIFIER})\(\s*(?:{IDENTIFIER}|{LITERAL})?\s*\)\s*;')
RETURN_LITERAL = re.compile(rf'return\s+{LITERAL}\s*;')
FORWARDING_ASSIGNMENT = re.compile(
    rf'{ASSIGNMENT}(?:(?P<identity>{IDENTIFIER})|new (?:java\.lang\.)?StringBuilder'
    rf'\(\s*(?P<copy>{IDENTIFIER})\s*\)\.toString\(\))\s*;')


def verified_switch_support(item, code):
    """Tie a verified constant character selector to the assignment and return on its selected branch."""
    value = item["java_value"]
    if value.get("origin") not in FIXED_ORIGINS:
        return []
    steps = value["supporting_steps"]
    matched = {}
    for role, syntax in (("constant_string_index", STRING_INDEX), ("constant_switch_selector", SWITCH_HEADER),
                         ("switch_case_selected", CHAR_CASE), ("helper_return", RETURN_LOCAL)):
        candidates = [(step, syntax.fullmatch(code.get(location(step), ""))) for step in steps if step["role"] == role]
        if len(candidates) != 1 or candidates[0][1] is None:
            return []
        matched[role] = candidates[0]
    (index, index_expr), (switch, switch_expr), (branch, branch_expr), (returned, return_expr) = matched.values()
    if (len({step["file_id"] for step in (index, switch, branch, returned)}) != 1
            or not index["line"] < switch["line"] < branch["line"] < returned["line"]
            or index_expr["target"] != switch_expr["target"]):
        return []

    file_id = index["file_id"]
    definitions, assignments = [], []
    for step in steps:
        if step["file_id"] != file_id or step["role"] not in {"local_definition", "local_assignment"}:
            continue
        statement = STRING_DEFINITION.fullmatch(code.get(location(step), ""))
        if statement and step["line"] < index["line"] and statement["target"] == index_expr["text"]:
            definitions.append((step, statement["value"][1:-1]))
        if statement and branch["line"] < step["line"] < returned["line"] and statement["target"] == return_expr["target"]:
            assignments.append(step)
    if len(definitions) != 1 or len(assignments) != 1:
        return []
    definition, text = definitions[0]
    offset = int(index_expr["index"])
    if not text.isascii() or offset >= len(text) or text[offset] != branch_expr["value"]:
        return []
    calls = [step for step in steps if step["role"] == "verified_helper_call"]
    if len(calls) != 1 or location(calls[0]) not in code:
        return []
    return [("selector_value", definition), ("selector_expression", index), ("switch_expression", switch),
            ("branch_decision", branch), ("branch_assignment", assignments[0]), ("helper_return", returned),
            ("helper_call", calls[0]), ("file_operation", item["api"])]


def forwarding_return(point, method, returns, code):
    """Check a visible simple identity or StringBuilder-copy return in an attributed implementation."""
    file_id, first = location(point)
    header = re.compile(rf'(?:public\s+)?(?:java\.lang\.)?String\s+{re.escape(method)}'
                        rf'\(\s*(?:java\.lang\.)?String\s+(?P<argument>{IDENTIFIER})\s*\)\s*\{{')
    declaration = first + (code.get((file_id, first), "").startswith("@"))
    signature = header.fullmatch(code.get((file_id, declaration), ""))
    if not signature:
        return []
    for returned in returns:
        value = RETURN_LOCAL.fullmatch(code.get(location(returned), ""))
        number = returned["line"]
        if returned["file_id"] != file_id or not declaration < number <= declaration + 6 or not value:
            continue
        assignment = FORWARDING_ASSIGNMENT.fullmatch(code.get((file_id, number - 1), ""))
        if (assignment and assignment["target"] == value["target"]
                and (assignment["identity"] or assignment["copy"]) == signature["argument"]):
            guard = re.compile(rf'if\s*\(\s*{re.escape(signature["argument"])}\s*==\s*null\s*\)'
                               rf'\s*return\s+{LITERAL}\s*;')
            earlier = {n: code[file_id, n] for n in range(declaration + 1, number - 1) if (file_id, n) in code}
            if len(earlier) > 1 or any(not guard.fullmatch(text) for text in earlier.values()):
                continue
            return [("dispatch_implementation", {"file_id": file_id, "line": declaration}),
                    *(("dispatch_null_guard", {"file_id": file_id, "line": n}) for n in earlier),
                    ("dispatch_value_transfer", {"file_id": file_id, "line": number - 1}),
                    ("dispatch_return", returned)]
    return []


def fixed_factory_argument(argument, call, steps, targets, returns, code):
    file_id, call_line = location(call)
    literals, helpers = [], []
    verified_returns = {location(step) for step in steps if step["role"] == "verified_dispatch_return"}
    for step in steps:
        if step["file_id"] != file_id or step["line"] >= call_line:
            continue
        text = code.get(location(step), "")
        if step["role"] == "local_definition" and (definition := STRING_DEFINITION.fullmatch(text)):
            if definition["target"] == argument:
                literals.append(step)
        if (step["role"] == "verified_helper_call" and location(step) in verified_returns
                and (helper := HELPER_ASSIGNMENT.fullmatch(text))):
            if helper["target"] == argument:
                helpers.append((step, helper["method"]))
    if len(literals) == 1 and not helpers:
        return [("fixed_actual_argument", literals[0])], targets
    if literals or len(helpers) != 1:
        return [], []
    helper_call, method = helpers[0]
    signature = re.compile(rf'(?:public\s+)?(?:java\.lang\.)?String\s+{re.escape(method)}'
                           rf'\(\s*(?:(?:java\.lang\.)?String\s+{IDENTIFIER})?\s*\)\s*\{{')
    origins = []
    for target in targets:
        target_file, line = location(target)
        start = line + code.get((target_file, line), "").startswith("@")
        if not signature.fullmatch(code.get((target_file, start), "")):
            continue
        returned = next((step for step in returns if location(step) == (target_file, start + 1)), None)
        if returned and RETURN_LITERAL.fullmatch(code.get(location(returned), "")) and code.get((target_file, start + 2)) == "}":
            origins.append((target, start, returned))
    if len(origins) != 1:
        return [], []
    target, start, returned = origins[0]
    return [("fixed_argument_helper_call", helper_call),
            ("fixed_argument_helper_definition", {"file_id": target["file_id"], "line": start}),
            ("fixed_argument_helper_return", returned)], [step for step in targets if step != target]


def verified_factory_support(item, code):
    """Show the bounded Java proof when every attributed factory implementation forwards a fixed input."""
    value = item["java_value"]
    if value.get("origin") not in FIXED_ORIGINS or not value.get("resolved_dispatch"):
        return []
    steps = value["supporting_steps"]
    calls = [ref for ref in steps if ref["role"] == "factory_call"]
    if len(calls) != 1:
        return []
    factory = calls[0]
    file_id = factory["file_id"]
    actual_arguments = {location(ref) for ref in steps if ref["role"] == "actual_argument_1"}
    factory_consumers = []
    for ref in steps:
        if (ref["role"] != "verified_dispatch_return" or ref["file_id"] != file_id
                or ref["line"] <= factory["line"] or location(ref) not in actual_arguments):
            continue
        expression = SINGLE_ARGUMENT_CALL.fullmatch(code.get(location(ref), ""))
        if not expression:
            continue
        binding = re.compile(rf'\b{re.escape(expression["receiver"])}\s*=')
        bound_at = next((n for n in (factory["line"], factory["line"] - 1)
                         if binding.search(code.get((file_id, n), ""))), None)
        if bound_at is not None:
            factory_consumers.append((ref, expression, bound_at))
    if len(factory_consumers) != 1:
        return []
    call, expression, bound_at = factory_consumers[0]
    targets = [step for step in steps if step["role"] == "dispatch_target_method"]
    returns = [step for step in steps if step["role"] == "helper_return"]
    context = [(step["role"], step) for step in steps if step["role"] in FACTORY_TARGETS]
    argument, targets = fixed_factory_argument(expression["argument"], call, steps, targets, returns, code)
    if not argument or not targets or not context:
        return []
    support = [("factory_receiver", {"file_id": file_id, "line": bound_at}), ("factory_call", factory),
               *context, *argument, ("dispatch_return", call)]
    for target in targets:
        flow = forwarding_return(target, expression["method"], returns, code)
        if not flow:
            return []
        support.extend(flow)
    support.extend(
        ("helper_return", step) for step in returns
        if step["file_id"] == file_id and step["line"] > call["line"]
        and (returned := RETURN_LOCAL.fullmatch(code.get(location(step), "")))
        and returned["target"] == expression["target"]
    )
    support.extend(("path_value_binding", step) for step in steps
                   if step["role"] == "static_final_read" and step["file_id"] == file_id)
    return [*support, ("file_operation", item["api"])]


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


def visible(ref, sources):
    lines = sources.get(ref["file_id"], ())
    return 1 <= ref["line"] <= len(lines) and lines[ref["line"] - 1].strip()


def role_citations(operand, sources):
    citations = {}
    for check in operand["checks"]:
        point = next((ref for ref in check["cited"] + check["expected"] if visible(ref, sources)), None)
        if point is None:
            return None
        citations[check["role"]] = coordinate(point)
    if not visible(operand["api"], sources):
        return None
    citations["file_operation"] = coordinate(operand["api"])
    return citations


def proof_for_operand(operand, citations, **proof):
    return {**proof, "api": operand["api"], "path_operand": operand["path_operand"], "citations": citations}


def same_operand(proof, operand):
    return proof["api"] == operand["api"] and proof["path_operand"] == operand["path_operand"]


def grounded_citation_status(audit, proofs, verdict):
    if not proofs:
        return None
    complete = [
        any(same_operand(proof, operand) and all(
            proof["citations"].get(check["role"]) in {coordinate(ref) for ref in check["expected"]}
            for check in operand["checks"]
        ) for proof in proofs)
        for operand in audit["operands"]
    ]
    covered = bool(complete) and (all(complete) if verdict == "LIKELY_FP" else any(complete))
    return "CITED" if covered else "MISSING_DECISIVE_CITATIONS"


def fixed_explanation(item, sources):
    operand = fixed_operand_check(item, set())
    if operand is None or (citations := role_citations(operand, sources)) is None:
        return None
    value = item["java_value"]
    origin = value.get("origin")
    operation = citations["file_operation"]
    if operand["basis"] == "same_operand_directory_check":
        real = value["directory_check"]["status"] == "checked_real_path_prefix"
        check = citations["directory_check"]
        if real:
            explanation = (f"Tại {check}, nhánh đi tới thao tác tệp {operation} kiểm tra tiền tố của cùng đường dẫn "
                           "sau khi gọi toRealPath. Xác minh áp dụng tại thời điểm kiểm tra.")
        else:
            explanation = (f"Tại {check}, nhánh đi tới thao tác tệp {operation} kiểm tra tiền tố theo thành phần "
                           "của cùng đường dẫn đã normalize. Việc phân giải liên kết cần căn cứ riêng.")
        return proof_for_operand(operand, citations, kind="directory_check", scope="same_operand", origin=origin,
                                 explanation=explanation)
    if origin not in FIXED_ORIGINS:
        return None

    dependence = "giá trị cố định và cấu hình JVM" if origin == "configuration_value" else "giá trị cố định"
    scope = f"Trên các nhánh đã phân tích, đường dẫn tại thao tác tệp {operation} chỉ phụ thuộc vào {dependence}."
    if "factory_target" in citations:
        kind = "factory_dispatch"
        explanation = (f"Java đối chiếu vị trí chọn lớp tại {citations['factory_target']} và giá trị trả về "
                       f"tại {citations['dispatch_return']}. {scope}")
    elif "branch_decision" in citations:
        kind = "branch"
        explanation = f"Dòng {citations['branch_decision']} xác định nhánh cho giá trị được dùng. {scope}"
    else:
        facts = statement_facts(value["supporting_steps"], sources)
        proof = collection_explanation(facts, sources)
        if proof is None:
            return None
        citations.update({role: coordinate(fact) for role, fact in facts.items()})
        explanation = f"{proof['explanation']} {scope} Giới hạn thư mục cần được kiểm tra riêng."
        return proof_for_operand(operand, citations, **{**proof, "explanation": explanation, "origin": origin})
    return proof_for_operand(operand, citations, kind=kind, scope="modeled_operand", origin=origin,
                             explanation=f"{explanation} Giới hạn thư mục cần được kiểm tra riêng.")


def verified_java_explanations(row, payload, verdict):
    if verdict not in {"LIKELY_FP", "UNKNOWN"}:
        return []
    sources = {file["file_id"]: file["lines"] for file in (row["source"], *row["helpers"])}
    if verdict == "LIKELY_FP":
        return [proof for item in payload.get("file_operand_evidence", [])
                if (proof := fixed_explanation(item, sources))]

    explanations = []
    for operand in unknown_checks(payload, set()):
        if operand["basis"] != "conditional_java_input" or (citations := role_citations(operand, sources)) is None:
            continue
        explanation = (
            f"Trên nhánh đọc thành công phần tử tại {citations['branch_input_value']}, Java lần được tham số HTTP "
            f"từ {citations['input_source']} đến đường dẫn dùng tại thao tác tệp {citations['file_operation']}. "
            "Giới hạn thư mục tại thao tác này còn cần xác minh để kết luận."
        )
        explanations.append(proof_for_operand(operand, citations, kind="conditional_http_parameter",
                                              scope="modeled_branch", explanation=explanation))
    return explanations


def input_route_explanations(row, payload, response):
    if response["verdict"] != "LIKELY_TP":
        return []
    sources = {file["file_id"]: file["lines"] for file in (row["source"], *row["helpers"])}
    explanations = []
    for operand in positive_checks(payload, {location(ref) for ref in response["citations"]}):
        if (citations := role_citations(operand, sources)) is None:
            continue
        via = f", qua bước truyền tại {citations['dataflow_step']}," if "dataflow_step" in citations else ""
        route = f"từ đầu vào {citations['input_source']}{via} đến thao tác tệp {citations['file_operation']}."
        if operand["basis"] == "joern_candidate":
            statement = f"Joern tìm được một đường đi ứng viên {route}"
            limit = "Khả năng nhánh thực sự chạy và giới hạn thư mục cần được đối chiếu riêng."
            scope = "candidate_static_route"
        else:
            statement = f"Java lần được một luồng giá trị {route}"
            limit = "Xác minh áp dụng trên các nhánh đã phân tích. Giới hạn thư mục cần được đối chiếu riêng."
            scope = "modeled_branch"
        explanations.append(proof_for_operand(operand, citations, kind=operand["basis"], scope=scope,
                                              explanation=f"{statement} {limit}"))
    return explanations
