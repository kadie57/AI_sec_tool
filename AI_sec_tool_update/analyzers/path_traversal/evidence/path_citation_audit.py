"""Check citation coverage against saved Path Traversal evidence."""

from collections import defaultdict

VERSION = "path-citation-audit-v4"
FIXED_ROLES = {
    "list_append": "Thêm phần tử được đọc",
    "list_remove_index": "Xóa phần tử làm đổi vị trí",
    "list_get_by_index": "Đọc phần tử theo chỉ số",
    "map_put_for_key": "Ghi giá trị vào đúng khóa",
    "map_get_by_key": "Đọc giá trị từ đúng khóa",
    "branch_decision": "Chọn nhánh quyết định giá trị",
}
ROLE_LABELS = {
    **FIXED_ROLES,
    "input_source": "Nguồn đầu vào",
    "dataflow_step": "Bước truyền giá trị",
    "file_operation": "Thao tác tệp",
    "directory_check": "Kiểm tra giới hạn thư mục",
    "missing_link": "Vị trí cần xác minh thêm",
    "factory_target": "Nơi factory chọn lớp thực thi hoặc xác định cấu hình chọn lớp",
    "dispatch_return": "Dòng trả về của lớp thực thi hoặc lời gọi đã xác minh giá trị trả về",
    "branch_input_value": "Dòng đọc phần tử tham số trên nhánh Java đã lần được",
}
BRANCH_ROLES = {"if_true", "if_false", "conditional_true", "conditional_false", "switch_case_selected"}
GAP_STATUSES = {
    "no_candidate_path": "Joern trả về 0 đường đi tới đối số này.",
    "no_matched_http_read": "Joern chưa gắn được lệnh đọc đầu vào vào đồ thị.",
    "operand_not_unique_in_cpg": "Chưa gắn được duy nhất lời gọi và đối số trong đồ thị Joern.",
}
EXTERNAL_ORIGINS = {"external_input_in_expression", "possible_external_input_in_expression"}
FIXED_ORIGINS = {"fixed_value", "configuration_value"}
INPUT_ROLES = {"verified_http_read", "http_header_enumeration", "http_parameter_map", "http_parameter_values"}
DIRECTORY_CHECKS = {"checked_lexical_path_prefix", "checked_real_path_prefix"}
FACTORY_TARGETS = {"factory_return_target", "factory_resource_target", "factory_reflective_class"}


def location(ref):
    return ref["file_id"], ref["line"]


def reference(coordinate):
    return {"file_id": coordinate[0], "line": coordinate[1]}


def decisive_roles(steps):
    coordinates = defaultdict(set)
    for step in steps:
        role = step["role"].removeprefix("fixed_alternative_")
        if role.removeprefix("helper_") in BRANCH_ROLES:
            role = "branch_decision"
        if role in FIXED_ROLES:
            coordinates[role].add(location(step))

    roles = []
    if "list_get_by_index" in coordinates:
        roles += [r for r in ("list_remove_index", "list_get_by_index") if r in coordinates]
        if "list_remove_index" not in coordinates and "list_append" in coordinates:
            roles.insert(0, "list_append")
    if "map_get_by_key" in coordinates:
        roles += [r for r in ("map_put_for_key", "map_get_by_key") if r in coordinates]
    if not roles and "branch_decision" in coordinates:
        roles.append("branch_decision")
    return {role: sorted(coordinates[role]) for role in roles}


def citation_candidates(steps, source_lines):
    """Create a short, role-based list from source lines visible to the model."""
    candidates = []
    for role, coordinates in decisive_roles(steps).items():
        snippets = []
        for file_id, line in coordinates:
            lines = source_lines.get(file_id, ())
            if 1 <= line <= len(lines) and (code := lines[line - 1].strip()):
                snippets.append({"file_id": file_id, "line": line, "code": code})
        if snippets:
            candidates.append({"role": role, "description": ROLE_LABELS[role], "references": snippets})
    return candidates


def operand_check(api, operand, roles, cited, *, basis):
    checks = [{
        "role": role,
        "expected": [reference(point) for point in locations],
        "cited": [reference(point) for point in locations if point in cited],
    } for role, locations in roles.items()]
    return {
        "api": api, "path_operand": operand, "basis": basis, "checks": checks,
        "status": "CITED" if all(check["cited"] for check in checks) else "MISSING_DECISIVE_CITATIONS",
    }


def target_locations(target):
    operand = {**reference(location(target)), "position": target.get("path_input")}
    api = {key: target[key] for key in ("file_id", "owner", "method")}
    api["line"] = target.get("api_line", target["line"])
    return api, operand


def fixed_checks(prompt, cited):
    operands = []
    for item in prompt.get("file_operand_evidence", []):
        value = item["java_value"]
        directory = value.get("directory_check", {})
        if directory.get("status") in DIRECTORY_CHECKS:
            checks = sorted({location(ref) for ref in directory["references"] if ref["role"].endswith("_check")})
            if checks:
                roles = {"directory_check": checks, "file_operation": [location(item["api"])]}
                operands.append(operand_check(item["api"], item["path_operand"], roles, cited,
                                              basis="same_operand_directory_check"))
            continue
        if value.get("origin") in EXTERNAL_ORIGINS:
            continue
        roles = decisive_roles(value["supporting_steps"])
        if not roles and value.get("origin") in FIXED_ORIGINS and value.get("resolved_dispatch"):
            refs = value["resolved_dispatch"]["references"]
            targets = {location(ref) for ref in refs if ref["role"] in FACTORY_TARGETS}
            implementations = {ref["file_id"] for ref in refs if ref["role"] == "dispatch_target_method"}
            returns = {location(ref) for ref in refs if ref["role"] == "verified_dispatch_return"
                       or (ref["role"] == "helper_return" and ref["file_id"] in implementations)}
            if targets and returns:
                roles = {"factory_target": sorted(targets), "dispatch_return": sorted(returns),
                         "file_operation": [location(item["api"])]}
        if roles:
            operands.append(operand_check(item["api"], item["path_operand"], roles, cited, basis="verified_java_value"))
    return operands


def input_routes(operation):
    for path in operation["paths"]:
        yield [location(path["source"])], [location(step) for step in path["steps"]], "joern_candidate", (
            path.get("omitted_steps", 0) + path.get("unlocated_nodes", 0))
    value = operation["target"].get("java_operand_value") or {}
    if value.get("origin") not in EXTERNAL_ORIGINS:
        return
    steps = value.get("request_input_branch", {}).get("input_steps", []) or value.get("steps", [])
    sources = [location(step) for step in steps if step["role"] in INPUT_ROLES]
    if sources:
        yield sources, [location(step) for step in steps], "verified_java_input", 0


def input_route_roles(operation, api, operand):
    destinations = {location(api), location(operand)}
    for sources, steps, basis, omitted in input_routes(operation):
        middle = list(dict.fromkeys(point for point in steps if point not in destinations and point not in sources))
        if omitted and not middle:
            continue
        roles = {"input_source": sorted(set(sources))}
        if middle:
            roles["dataflow_step"] = middle
        roles["file_operation"] = sorted(destinations)
        yield roles, basis


def flow_citation_candidates(project):
    """Show one coherent route per operand using only coordinates already in the request."""
    candidates = []
    for operation in project["operations"]:
        api, operand = target_locations(operation["target"])
        roles, basis = next(input_route_roles(operation, api, operand), ({}, None))
        if roles:
            # The first and last intermediate steps summarize long displayed traces.
            refs = {role: [reference(point) for point in dict.fromkeys((points[0], points[-1]))]
                    for role, points in roles.items()}
            candidates.append({"basis": basis, **refs})
    return candidates


def positive_checks(prompt, cited):
    operands = []
    for operation in prompt.get("project_flow", {}).get("operations", []):
        api, operand = target_locations(operation["target"])
        candidates = [operand_check(api, operand, roles, cited, basis=basis)
                      for roles, basis in input_route_roles(operation, api, operand)]
        if candidates:
            # Choose a single route; citations from different paths cannot complete one another.
            operands.append(max(candidates, key=lambda candidate: (
                candidate["status"] == "CITED", sum(bool(check["cited"]) for check in candidate["checks"]),
            )))
    return operands


def unknown_checks(prompt, cited):
    operands = []
    project = prompt.get("project_flow", {})
    operations = project.get("operations", [])
    for operation in operations:
        api, operand = target_locations(operation["target"])
        state = operation["status"]
        value = operation["target"].get("java_operand_value") or {}
        directory = value.get("directory_check", {})
        unresolved = {location(step) for step in value.get("steps", []) if step["role"] == "helper_return_unresolved"}
        if (not unresolved and value.get("origin") in EXTERNAL_ORIGINS and value.get("request_parameter_route")
                and directory.get("status") not in DIRECTORY_CHECKS):
            steps = value["steps"]
            source = sorted({location(step) for step in steps
                             if step["role"] in {"http_parameter_map", "http_parameter_values"}})
            read = sorted({location(step) for step in steps if step["role"] == "http_parameter_array_element"})
            if source and read:
                roles = {"input_source": source, "branch_input_value": read, "file_operation": [location(api)]}
                result = operand_check(api, operand, roles, cited, basis="conditional_java_input")
                operands.append({**result, "reason": "Java lần được đầu vào tới thao tác tệp trên nhánh đọc thành công "
                                                     "phần tử tham số. Chưa xác minh giới hạn thư mục tại thao tác này."})
                continue
        if unresolved:
            points, reason = unresolved, "Chưa xác minh giá trị helper trả về."
        elif state in GAP_STATUSES:
            points, reason = {location(api), location(operand)}, GAP_STATUSES[state]
        elif state == "candidate_paths" and value.get("origin", "unknown") == "unknown":
            points, reason = {location(operand)}, "Có đường ứng viên. Giá trị thực tế tại đối số cần xác minh thêm."
        elif directory.get("status") == "construction_only_in_trace":
            points = {location(api), *(location(ref) for ref in directory["references"])}
            reason = "Đã thấy đường dẫn được dựng từ đầu vào. Cần đối chiếu giới hạn thư mục tại thao tác tệp."
        else:
            continue
        result = operand_check(api, operand, {"missing_link": sorted(points)}, cited, basis="unresolved_evidence")
        operands.append({**result, "reason": reason})
    if project.get("unverified_operand_count"):
        linked = set()
        for operation in operations:
            api, operand = target_locations(operation["target"])
            linked.add((location(api), api["owner"], api["method"], operand["position"]))
        uses = prompt.get("java_evidence", {}).get("same_method_path_use", {}).get("uses", [])
        for use in uses:
            target = {"file_id": "F0", "path_input": use["path_input"], **use["operation"]}
            key = (location(target), target["owner"], target["method"], target["path_input"])
            if key in linked:
                continue
            api, operand = target_locations(target)
            result = operand_check(api, operand, {"missing_link": [location(api)]}, cited, basis="unresolved_evidence")
            operands.append({**result, "reason": "Java nhận diện thao tác. Đối số chưa được gắn vào truy vấn Joern."})
    return operands


def check_citations(prompt, response):
    """Measure cited coordinates. Leave the saved explanation and verdict intact."""
    citations = response["citations"]
    cited = {location(item) for item in citations}
    verdict = response["verdict"]
    if verdict == "LIKELY_FP":
        operands = fixed_checks(prompt, cited)
        complete = all(item["status"] == "CITED" for item in operands)
        gap = "Yêu cầu chưa có bằng chứng Java về dòng quyết định trong phạm vi kiểm tra."
    elif verdict == "LIKELY_TP":
        operands = positive_checks(prompt, cited)
        complete = any(item["status"] == "CITED" for item in operands)
        gap = "Yêu cầu chưa có chuỗi nguồn đến đúng thao tác tệp để đối chiếu."
        project = prompt.get("project_flow", {})
        operations = project.get("operations", [])
        if (not operands and operations and project.get("unverified_operand_count") == 0 and all(
            (op["target"].get("java_operand_value") or {}).get("origin") in FIXED_ORIGINS for op in operations
        )):
            return {"status": "EVIDENCE_CONFLICT", "model_citations": citations, "operands": [],
                    "reason": "Trong phạm vi Java đã phân tích, các đối số tại thao tác tệp chỉ phụ thuộc "
                              "giá trị cố định hoặc cấu hình JVM. Cần thẩm định lại nhãn đã lưu."}
    else:
        operands = unknown_checks(prompt, cited)
        complete = any(item["status"] == "CITED" for item in operands)
        gap = "Bằng chứng đã lưu chưa chỉ rõ tọa độ của mắt xích cần xác minh thêm."
    if not operands:
        return {"status": "EVIDENCE_GAP", "reason": gap, "model_citations": citations, "operands": []}
    status = "CITED" if complete else "MISSING_DECISIVE_CITATIONS"
    return {"status": status, "model_citations": citations, "operands": operands}
