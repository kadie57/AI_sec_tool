"""Link a reported verdict to role-specific lines of an already verified operand path."""

from collections import Counter
import re

from .command_path_review import CONTROL_EFFECTS, INDEPENDENT_ORIGINS, coordinate, verified_child_uses


READ_STEP = re.compile(r"\.\s*(?:get|charAt)\s*\(")
VALUE_STEP = re.compile(r"(?<![!=<>])=(?!=)|\breturn\b|\.\s*(?:add|put|remove|decode|decodeBase64|encodeBase64)\s*\(")
COMMAND_EFFECTS = CONTROL_EFFECTS | {"command_text"}
VALUE_CHECK_ROLES = ("list_removal", "element_read", "branch_condition", "literal_return",
                     "literal_assignment", "reaching_read", "program_lookup", "value_determination")
EFFECT_DESCRIPTION = {"program_selection": "chọn chương trình", "interpreter_text": "nội dung trình thông dịch",
                      "environment": "môi trường tiến trình"}


def locations(row):
    return {file["file_id"]: file["lines"] for file in (row["source"], *row["helpers"])}


def source_line(files, ref):
    file_id, number = coordinate(ref)
    lines = files.get(file_id, ())
    return lines[number - 1].strip() if 1 <= number <= len(lines) else ""


def location_text(ref):
    return f"{ref['file_id']}:{ref['line']}"


def proof_roles(row, path, child=None):
    context = row["review_context"]
    sink = path["Sink"]
    files = locations(row)
    operand = {"file_id": sink["file_id"], "line": sink["argument_line"]}
    call = {"file_id": sink["file_id"], "line": sink["line"]}
    execution = context.get("execution")
    source = path["Source"]
    excluded = {coordinate(ref) for ref in [*source, operand, call]}
    steps = [ref for ref in path["Steps"] if coordinate(ref) not in excluded and source_line(files, ref)]
    if not steps and operand in path["Steps"]:
        steps = [operand]
    transfer = [ref for ref in steps if VALUE_STEP.search(source_line(files, ref))]
    roles = {"operand": [operand]}
    if context.get("scope") == "process_builder_configuration":
        roles["configuration"] = [call]
        roles["process_start"] = [{key: execution[key] for key in ("file_id", "line")}] if execution else []
    else:
        roles["process_start"] = [call]
    if path["value_origin"] == "http_input_in_value":
        roles["http_source"] = source
        roles["value_transfer"] = transfer or steps or ([operand] if operand in source or operand in path["Steps"] else [])
        for ref in path.get("caller_transfer", []):
            roles.setdefault(ref["kind"], []).append({key: ref[key] for key in ("file_id", "line")})
        if sink["effect"] == "environment":
            roles["program_lookup"] = [child["program_lookup"]] if child else []
            roles["child_use"] = [child["reference"]] if child else []
    else:
        reads = [ref for ref in steps if READ_STEP.search(source_line(files, ref))]
        roles["value_determination"] = steps
        if reads:
            roles["reaching_read"] = reads
    return roles


def candidate_path(path, verdict):
    effect, origin = path["Sink"]["effect"], path["value_origin"]
    if verdict == "LIKELY_TP":
        return origin == "http_input_in_value" and (effect in CONTROL_EFFECTS
                                                    or (effect == "environment" and verified_child_uses(path)))
    return verdict == "LIKELY_FP" and origin in INDEPENDENT_ORIGINS


def missing_roles(roles, cited):
    return [role for role, refs in roles.items() if not any(coordinate(ref) in cited for ref in refs)]


def audit_proof(row, result):
    verdict = result.get("assessment", {}).get("verdict")
    if verdict not in {"LIKELY_TP", "LIKELY_FP"}:
        return None
    context = row["review_context"]
    selected = set(result["evidence_validation"]["path_ids"])
    cited = {coordinate(ref) for ref in result["assessment"]["citations"]}
    audits = []
    selected_command = False
    for path in context["paths"]:
        if path["path_id"] not in selected or not candidate_path(path, verdict):
            continue
        children = verified_child_uses(path) if path["Sink"]["effect"] == "environment" and verdict == "LIKELY_TP" else [None]
        variants = [missing_roles(proof_roles(row, path, child), cited) for child in children]
        if variants:
            audits.append({"path_id": path["path_id"], "missing_roles": min(variants, key=len)})
            selected_command |= path["Sink"]["effect"] in COMMAND_EFFECTS
    if verdict == "LIKELY_FP" and not selected_command and any(
        path["Sink"]["effect"] in COMMAND_EFFECTS for path in context["paths"]
    ):
        audits.append({"path_id": None, "missing_roles": ["command_operand_not_selected"]})
    return {"complete": bool(audits) and all(not item["missing_roles"] for item in audits), "paths": audits}


def summarize_proofs(audits):
    available = [item for item in audits if item is not None]
    return {"decisive": len(available), "complete": sum(item["complete"] for item in available),
            "missing_roles": dict(Counter(role for item in available for role in sorted({
                role for path in item["paths"] for role in path["missing_roles"]})))}


def evidence_gaps(row):
    context = row["review_context"]
    files = locations(row)
    gaps = []
    if context.get("scope") == "process_builder_configuration" and not context.get("execution"):
        blocker = context.get("launch_blocker", {})
        gaps.append({**blocker, "reason": blocker.get("reason", "builder_start_unverified")})
    if context.get("status") == "target_unresolved":
        gaps.append({"reason": "target_unresolved"})
    for path in context["paths"]:
        sink, origin = path["Sink"], path["value_origin"]
        reason = None
        if origin == "unresolved":
            reason = "operand_value_unresolved"
        elif origin == "http_input_in_value":
            if sink["effect"] == "environment" and not verified_child_uses(path):
                reason = path.get("environment_gap") or (
                    "child_consumer_unverified" if path.get("environment_control") else "environment_entry_or_program_unverified")
            elif sink["effect"] not in CONTROL_EFFECTS | {"environment"}:
                reason = "execution_role_unverified"
        if reason:
            ref = {"file_id": sink["file_id"], "line": sink["argument_line"]}
            gaps.append({"path_id": path["path_id"], "reason": reason, "operand": sink["role"],
                         "operand_index": sink.get("operand_index"), **ref, "operand_text": source_line(files, ref),
                         "verified_source": path["Source"]})
            if candidates := path.get("child_environment_candidates"):
                gaps[-1]["child_environment_candidates"] = candidates
    if context.get("omitted_value_paths"):
        gaps.append({"reason": "value_path_budget_exceeded", "omitted": context["omitted_value_paths"]})
    return gaps


GAP_DESCRIPTION = {
    "configuration_replaced": "Cấu hình đã bị thay thế trước khi xác minh start().",
    "intervening_effect_unverified": "Chưa xác minh được ảnh hưởng của câu lệnh giữa cấu hình và start().",
    "builder_start_unverified": "Chưa xác minh được start() dùng cấu hình này.",
    "target_unresolved": "Chưa xác định duy nhất lời gọi khớp cảnh báo.",
    "operand_value_unresolved": "Chưa xác định được giá trị tới đối số trên nhánh này.",
    "child_consumer_unverified": "Chưa xác minh script đã chọn đọc đúng biến ở vị trí ảnh hưởng thực thi.",
    "environment_entry_or_program_unverified": "Đã có luồng tới envp. Còn thiếu chứng minh tên mục môi trường hoặc chương trình con được chạy.",
    "environment_entry_name_unverified": "Đã có luồng tới envp. Chưa chứng minh được tên mục môi trường từ giá trị tới đối số.",
    "child_program_or_env_vector_unverified": "Đã xác định giá trị mục môi trường. Chưa ghép được mục đó với chương trình con trên cùng nhánh.",
    "execution_role_unverified": "Đã truy được đầu vào tới đối số. Còn thiếu chứng minh vai trò của đối số đối với việc thực thi.",
    "value_path_budget_exceeded": "Một số đường chưa được phân tích trong giới hạn hiện tại.",
}
REVIEW_DESCRIPTION = {
    "model_abstained": "Qwen giữ UNKNOWN. Chưa chọn được đường bằng chứng giải thích kết luận.",
    "invalid_evidence_selection": "Mã bằng chứng cần trùng với một mã duy nhất trong gói đầu vào.",
    "missing_evidence_selection": "Còn thiếu mã cho đường mà kết luận dựa vào.",
    "incomplete_proof_chain": "Còn thiếu vai trò bằng chứng bắt buộc trên đường được chọn.",
    "missing_fixed_operand_citation": "Còn thiếu dòng xác định giá trị cố định trên đường đến đối số.",
    "missing_execution_operand_citation": "Còn thiếu dòng tại vị trí đối số điều khiển thực thi.",
    "missing_environment_assignment_citation": "Còn thiếu dòng đưa giá trị vào envp.",
    "missing_environment_consumer_citation": "Còn thiếu dòng đọc biến tương ứng ở chương trình con.",
    "missing_matching_input_path_citation": "Còn thiếu dòng nối nguồn với đối số trên đường được chọn.",
    "positive_without_confirmed_input_path": "Còn thiếu đường đã xác minh từ nguồn đến đối số ảnh hưởng thực thi.",
    "negative_proof_incomplete": "Còn đường có dữ liệu đầu vào hoặc chưa xác định được giá trị tại điểm thực thi.",
    "input_path_reaches_execution_operand": "Có đường từ đầu vào tới đối số ảnh hưởng thực thi cần được giải thích.",
}


def explain_gap(gap):
    prefix = f"{gap['path_id']} " if "path_id" in gap else ""
    if "file_id" in gap:
        prefix += f"{location_text(gap)}. "
    source = ", ".join(map(location_text, gap.get("verified_source", [])))
    known = f"Nguồn đã xác minh tại {source}. " if source else ""
    operand = f"Đối số {gap['operand']}. " if "operand" in gap else ""
    explanation = prefix + operand + known + GAP_DESCRIPTION.get(gap["reason"], gap["reason"])
    if candidates := gap.get("child_environment_candidates"):
        reads = ", ".join(f"{use['name']} tại {location_text(use['reference'])}" for use in candidates)
        explanation += f" Chương trình con đọc {reads}. Cần đối chiếu tên biến với mục envp trên đường này."
    return explanation


def value_check_refs(cards, *, limit=4):
    refs = {}
    for role in VALUE_CHECK_ROLES:
        for card in cards:
            for ref in card["references"].get(role, []):
                refs.setdefault(coordinate(ref), ref)
    return list(refs.values())[:limit]


def diagnose_unknown(row, result):
    if result.get("assessment", {}).get("verdict") != "UNKNOWN" or "review_context" not in row:
        return None
    validation = result["evidence_validation"]
    reason = validation["reason"]
    context = row["review_context"]
    by_id = {path["path_id"]: path for path in context["paths"]}
    evidence = row.get("evidence_cards", {})
    ids = result.get("evidence_selection", {}).get("evidence_ids", [])
    cards = [evidence[key] for key in ids if key in evidence and evidence[key].get("path_id") in by_id]
    conflict = reason == "input_path_reaches_execution_operand"
    if conflict:
        conflicting = set(validation["path_ids"])
        cards = [card for card in cards if card["path_id"] in conflicting]
        if not cards:
            cards = [card for card in evidence.values() if card.get("path_id") in conflicting]
    selected = {card["path_id"] for card in cards}
    gaps = evidence_gaps(row)
    relevant = [gap for gap in gaps if not selected or gap.get("path_id") in selected or "path_id" not in gap]
    if not relevant and not conflict:
        relevant = gaps

    verified = []
    explanations = []
    command_first = sorted(cards, key=lambda card: card["operand"] not in COMMAND_EFFECTS)
    for card in command_first[:2]:
        path = by_id[card["path_id"]]
        refs = card["references"]
        operand = refs.get("operand", [])
        start = refs.get("process_start", [])
        value = value_check_refs([card], limit=3)
        if not value and path["Source"]:
            value = path["Source"][:2]
        verified.append({"path_id": path["path_id"], "value_origin": path["value_origin"],
                         "value_references": value, "operand_references": operand,
                         "start_references": start})
        if value and operand:
            origin = {"fixed_text": "giá trị cố định", "pinned_program": "chương trình từ tài nguyên đã xác minh",
                      "process_configuration": "giá trị cấu hình tiến trình"}.get(path["value_origin"], "nguồn và giá trị")
            where = ", ".join(map(location_text, value))
            text = f"Java xác minh {origin} tại {where}, tới đối số {location_text(operand[0])}"
            if start and start[0] != operand[0]:
                text += f" và điểm thực thi {location_text(start[0])}"
            if conflict:
                effect = EFFECT_DESCRIPTION.get(path["Sink"]["effect"])
                if effect:
                    text += f" với vai trò {effect}"
                if transfer := refs.get("value_transfer"):
                    steps = ", ".join(map(location_text, transfer[:3]))
                    text += f". Bước truyền giá trị tại {steps}"
                if refs.get("configuration"):
                    text += f". Cấu hình có hiệu lực tại {location_text(refs['configuration'][0])}"
            sentence = text + "."
            if sentence not in explanations:
                explanations.append(sentence)

    all_independent = bool(by_id) and not context.get("omitted_value_paths") and all(
        path["value_origin"] in INDEPENDENT_ORIGINS for path in by_id.values())
    missing_roles = validation.get("missing_roles", [])
    if conflict:
        status = "model_conflicts_with_verified_path"
        explanation = "Qwen chọn LIKELY_FP. Đường Java đã xác minh đầu vào tới đối số ảnh hưởng thực thi."
    elif relevant or missing_roles:
        status = "missing_evidence"
        details = [explain_gap(gap) for gap in relevant[:3]]
        if missing_roles:
            details.append("Thiếu dòng cho các vai trò " + ", ".join(missing_roles) + ".")
        explanation = " ".join(details)
    elif all_independent and explanations and reason == "model_abstained":
        status = "model_abstained_on_verified_value"
        explanation = "Qwen giữ UNKNOWN sau khi chọn các thẻ Java về giá trị độc lập với HTTP."
    elif all_independent and explanations and reason == "positive_without_confirmed_input_path":
        status = "model_conflicts_with_verified_value"
        explanation = "Qwen chọn LIKELY_TP từ thẻ về giá trị độc lập với HTTP. Bộ kiểm tra giữ UNKNOWN."
    else:
        status = "review_unresolved"
        explanation = REVIEW_DESCRIPTION.get(reason, result["assessment"]["explanation"])
    return {"status": status, "reason": reason, "verified_paths": verified, "gaps": relevant,
            "missing_roles": missing_roles, "explanation": " ".join([*explanations, explanation])}


def explain_review(row, result):
    assessment = result["assessment"]
    validation = result["evidence_validation"]
    context = row["review_context"]
    valid_paths = set(validation["path_ids"])
    selected = set(result.get("evidence_selection", {}).get("path_ids", []))
    paths = [path for path in context["paths"] if path["path_id"] in (valid_paths or selected)]
    execution = context.get("execution")
    if assessment["verdict"] == "UNKNOWN":
        verified = []
        for path in paths:
            sink = path["Sink"]
            source = ", ".join(map(location_text, path["Source"]))
            operand = f"{sink['file_id']}:{sink['argument_line']}"
            origin = f"nguồn {source}" if source else f"nguồn gốc {path['value_origin']}"
            verified.append(f"{path['path_id']} xác định {origin} tại đối số {sink['role']} ở {operand}")
        gaps = [gap for gap in evidence_gaps(row)
                if not selected or gap.get("path_id") in selected or "path_id" not in gap]
        if validation["reason"] == "model_abstained" and not gaps and verified:
            reason = "Các mắt xích đã chọn có trong gói. Qwen giữ UNKNOWN và chưa xác định được bước kiểm tra bổ sung."
        else:
            reason = (" ".join(map(explain_gap, gaps[:3])) or REVIEW_DESCRIPTION.get(validation["reason"])
                      or f"Bộ kiểm tra ghi nhận {validation['reason']}.")
        if validation.get("missing_roles"):
            reason += " Vai trò còn thiếu: " + ", ".join(validation["missing_roles"]) + "."
        return (". ".join(verified[:2]) + ". " if verified else "") + reason

    lines = locations(row)
    # Prefer a command operand over an auxiliary fixed environment or directory for the explanation.
    path = next((path for path in paths if path["Sink"]["effect"] in COMMAND_EFFECTS),
                paths[0])
    sink = path["Sink"]
    operand = {"file_id": sink["file_id"], "line": sink["argument_line"]}
    code = source_line(lines, operand)
    value = f"Đối số {sink['role']} tại {location_text(operand)}"
    if code:
        value += f" (\"{code[:160]}\")"
    if assessment["verdict"] == "LIKELY_FP":
        roles = proof_roles(row, path)
        steps = [ref for ref in roles.get("value_determination", []) if ref != operand]
        proof = ", ".join(map(location_text, steps[:6])) or location_text(operand)
        statement = f"{value} dùng giá trị độc lập với HTTP trên các đường đã xác minh. Căn cứ xác định và truyền giá trị ở {proof}."
    else:
        source = ", ".join(map(location_text, path["Source"]))
        statement = f"{value} nhận giá trị từ HTTP tại {source} trên đường {path['path_id']}."
        role = EFFECT_DESCRIPTION.get(sink["effect"])
        if role:
            statement += f" Vai trò đã xác minh là {role}."
        roles = proof_roles(row, path)
        if "caller_call" in roles:
            calls = ", ".join(map(location_text, roles["caller_call"]))
            parameters = ", ".join(map(location_text, roles["callee_parameter"]))
            statement += f" Lời gọi tại {calls} truyền giá trị qua tham số nhận tại {parameters}."
        transfer = roles["value_transfer"]
        statement += " Các bước truyền giá trị ở " + ", ".join(map(location_text, transfer[:4])) + "."
        if sink["effect"] == "environment":
            cited = {coordinate(ref) for ref in assessment["citations"]}
            child = next((use for use in verified_child_uses(path) if coordinate(use["reference"]) in cited), None)
            if child:
                statement += f" Chương trình con dùng biến {child['name']} ở {location_text(child['reference'])} tại vị trí ảnh hưởng thực thi."
    if execution:
        config = {"file_id": sink["file_id"], "line": sink["line"]}
        statement += (f" Cấu hình tại {location_text(config)} ({source_line(lines, config)}) còn hiệu lực khi tiến trình "
                      f"bắt đầu ở {location_text(execution)} ({source_line(lines, execution)}).")
    elif sink["line"] != sink["argument_line"]:
        statement += f" Lời gọi tiến trình ở {sink['file_id']}:{sink['line']}."
    return statement


def enforce_review_proof(row, result):
    assessment = result["assessment"]
    audit = audit_proof(row, result)
    if audit is not None:
        result["citation_audit"] = audit
        if not audit["complete"]:
            missing = sorted({role for path in audit["paths"] for role in path["missing_roles"]})
            result["evidence_validation"].update(status="insufficient", reason="incomplete_proof_chain",
                                                 missing_roles=missing or ["verified_operand_path"])
            assessment["verdict"] = "UNKNOWN"
    assessment["explanation"] = explain_review(row, result)
    result["explanation_origin"] = "verified_evidence"
