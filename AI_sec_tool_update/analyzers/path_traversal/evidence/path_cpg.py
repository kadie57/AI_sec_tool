"""Trace candidate CPG paths between typed HTTP reads and exact file operands."""

from collections import Counter, defaultdict
from itertools import chain
import base64
import json
import os
from pathlib import Path
import re

from common.joern_project import snapshot_import
from common.run_io import run_command

from ..prepare_path_evidence import FACTORY_DISPATCH, LOCAL_FLOW, PROBE, decode_sites


PATH_LIMIT = 8
DISPLAY_PATHS = 2
DISPLAY_STEPS = 6
COLLECTION_STEP_PRIORITY = {
    "list_get_by_index": 0, "map_get_by_key": 0,
    "list_remove_index": 1, "map_put_for_key": 1, "list_append": 2,
}
NODE_PRIORITY = {"Return": 0, "Call": 1}
PATH_BUILD_ROLES = {"path_construction", "lexical_normalization", "canonicalization", "basename_extraction"}
MAX_PATH_CONTEXT_LINES = 12
PROPERTY_LINE = re.compile(r"[ \t]*([A-Za-z0-9_.-]+)[ \t]*=[ \t]*([A-Za-z_$][A-Za-z0-9_$]*)")
OPERAND_MEANINGS = {
    "fixed_value": "Verified Java value: the exact file operand comes from fixed expressions on the modeled branches.",
    "configuration_value": "Verified Java value: the exact file operand depends only on fixed expressions and JVM "
                           "configuration on the modeled branches.",
    "external_input_in_expression": "A verified HTTP read contributes to the operand expression on the modeled branches.",
    "possible_external_input_in_expression": "A verified HTTP read can contribute to the operand on a modeled branch. "
                                            "Other branches can supply a different value.",
    "unknown": "The complete operand value remains unresolved. The individual steps below are verified Java observations.",
}
HEADER_FLOW_ROLES = {"http_header_enumeration", "header_element_from_receiver", "url_decode_from_argument_1"}
HELPER_DECISIONS = {
    "helper_if_true": "if condition is true",
    "helper_if_false": "if condition is false",
    "helper_conditional_true": "conditional expression selects the true value",
    "helper_conditional_false": "conditional expression selects the false value",
    "helper_switch_case_selected": "switch selects this case",
}


def project_sites(files, root, graph, jars, *, value_facts=False, properties=None, collection_steps=None,
                  source_candidates=None, library_candidates=False):
    classes, empty = graph / "classes", graph / "empty"
    classes.mkdir()
    empty.mkdir()
    inputs = graph / "java-files.tsv"
    inputs.write_text("".join(f"{name}\t{root / name}\n" for name in files), encoding="utf-8")
    resource_index = graph / "factory-properties.tsv"
    properties = properties or {}
    with resource_index.open("x", encoding="utf-8") as stream:
        for name, file in properties.items():
            for number, line in enumerate(file["masked_source"].splitlines(), 1):
                if match := PROPERTY_LINE.fullmatch(line):
                    key, value = match.groups()
                    stream.write(f"{name}\t{number}\t{key}\t{value}\n")
    run_command(["javac", "-J-XX:-UsePerfData", "--release", "17", "-proc:none", "-d", str(classes),
                 str(PROBE), str(LOCAL_FLOW), str(FACTORY_DISPATCH)],
                graph / "javac.log", 60, cwd=graph)
    output = run_command([
        "java", "-XX:-UsePerfData", "-Dpath.evidence.projectSites=true", f"-Dpath.evidence.valueFacts={str(value_facts).lower()}",
        f"-Dpath.evidence.sourceCandidates={str(source_candidates is not None).lower()}",
        f"-Dpath.evidence.libraryCandidates={str(library_candidates).lower()}",
        "-cp", str(classes), "PathEvidenceProbe", str(inputs),
        os.pathsep.join(map(str, jars)) or str(empty), str(empty), str(resource_index),
    ], graph / "java.log", 120, cwd=graph)
    header, *records = output.splitlines()
    sections = {}
    name = None
    for record in records:
        if record.startswith("FILE\t"):
            name = record.split("\t", 1)[1]
            if name not in files or name in sections:
                raise ValueError(f"Unexpected Java project probe file: {name}")
            sections[name] = [header]
        elif name is None:
            raise ValueError("Java project probe omitted a file marker.")
        else:
            sections[name].append(record)
    if sections.keys() != files.keys():
        raise ValueError("Java project probe did not cover the staged sources.")
    indexed = defaultdict(list)
    lengths = {name: len(file["masked_source"].splitlines()) for name, file in (files | properties).items()}
    for name, section in sections.items():
        core = [line for line in section
                if not line.startswith(("CTOR\t", "FACT\t", "COLLECTION\t", "SOURCE_CANDIDATE\t",
                                        "LIBRARY_SOURCE_CANDIDATE\t"))]
        errors, found, uses = decode_sites("\n".join(core), lengths[name])
        if value_facts:
            add_probe_facts(section, found, uses, lengths)
        if collection_steps is not None:
            for record in section:
                if not record.startswith("COLLECTION\t"):
                    continue
                _, position, role = record.split("\t")
                position = int(position)
                if not 1 <= position <= lengths[name] or role not in COLLECTION_STEP_PRIORITY:
                    raise ValueError("Java collection step differs from its source coordinates or role.")
                collection_steps.setdefault((name, position), set()).add(role)
        if source_candidates is not None:
            for record in section:
                if record.startswith(("SOURCE_CANDIDATE\t", "LIBRARY_SOURCE_CANDIDATE\t")):
                    source_candidates.append(decode_source_candidate(record, name, lengths))
        for site in found.values():
            indexed[name, site["line"], site["method"]].append(site)
    return errors, indexed


def decode_source_candidate(record, path, lengths):
    (kind, owner, method, params, returns, line, end, column, *details, code) = record.split("\t")
    line, end, column = map(int, (line, end, column))
    if (not 1 <= line <= end <= lengths[path] or column < 1 or not base64.b64decode(code, validate=True)):
        raise ValueError("Source candidate differs from the Java snapshot.")
    candidate = {"path": path, "owner": owner, "method": method, "parameters": params.split(",") if params else [],
                 "return_type": returns, "line": line, "end_line": end, "column": column, "call_code": code}
    if kind == "LIBRARY_SOURCE_CANDIDATE":
        contract, origin, origin_line = details
        origin_line = int(origin_line)
        if not 0 <= origin_line <= lengths[path]:
            raise ValueError("Library input origin is outside the Java snapshot.")
        return {**candidate, "library": {"contract": contract, "origin": origin, "origin_line": origin_line or None}}
    definition, start, finish = details
    start, finish = map(int, (start, finish))
    if not 1 <= start <= finish <= lengths.get(definition, 0):
        raise ValueError("Source candidate definition differs from the Java snapshot.")
    return {**candidate, "definition": {"path": definition, "line": start, "end_line": finish}}


def add_probe_facts(section, sites, uses, lengths):
    origins = defaultdict(list)
    for site, operand, origin, *_ in uses:
        origins[site, operand].append(origin)
    facts = defaultdict(list)
    for record in section:
        fields = record.split("\t")
        if fields[0] == "CTOR":
            _, site_id, encoded = fields
            site = sites[int(site_id)]
            if site["method"] != "<init>" or "constructor_code" in site or not base64.b64decode(encoded, validate=True):
                raise ValueError("Constructor record differs from the typed Java site.")
            site["constructor_code"] = encoded
        elif fields[0] == "FACT":
            _, site, operand, file, first, last, role = fields
            key = int(site), int(operand)
            first, last = int(first), int(last)
            if key not in origins or not 1 <= first <= last <= lengths.get(file, 0):
                raise ValueError("Java value fact differs from its operand or source coordinates.")
            facts[key].append((file, first, last, role))
    for (site, operand), observations in origins.items():
        if len(observations) != 1:
            continue
        origin, = observations
        facts_at_operand = list(dict.fromkeys(facts[site, operand]))
        roles = {fact[-1] for fact in facts_at_operand}
        if (origin != "unknown" or {"verified_helper_call", "helper_return"} <= roles
                or "helper_return_unresolved" in roles or "excluded_branch" in roles):
            sites[site].setdefault("value_by_operand", {})[operand] = (origin, facts_at_operand)


def locate_operands(row, indexed, *, value_facts=False):
    path = row["source"]["path"]
    java = row["java_evidence"]
    operands = []
    for use in java.get("same_method_path_use", {}).get("uses", []):
        operation = use["operation"]
        candidates = [site for site in java["sites_in_anchor_methods"]
                      if all(site[key] == value for key, value in operation.items())]
        key = (path, operation["line"], operation["method"])
        project = indexed.get(key, [])
        ambiguous_location = len(project) > 1
        if value_facts and len(candidates) == 1:
            archived, = candidates
            project = [item for item in project if all(item.get(field) == value for field, value in archived.items())]
            if len(project) != 1:
                continue
            site, = project
        else:
            if len(candidates) != 1 or project != candidates:
                continue
            site, = candidates
        operand = use["path_input"]
        if operand == "receiver":
            index, line = 0, operation["line"]
        else:
            index = int(operand.removeprefix("argument_"))
            if not 1 <= index <= len(site["argument_lines"]):
                raise ValueError("Path operand differs from the verified Java argument list.")
            line = site["argument_lines"][index - 1]
        endpoint = (*key, index)
        proof = site.get("value_by_operand", {}).get(index)
        if value_facts and ambiguous_location:
            # Java has already selected a unique typed site. The constructor text
            # identifies it in Joern even when the operand value is unresolved.
            if "constructor_code" not in site:
                continue
            endpoint = (*endpoint, site["constructor_code"])
        target = {**operation, "parameters": site["parameters"], "path_input": operand, "line": line, "api_line": key[1]}
        operands.append((endpoint, target, proof) if value_facts else (endpoint, target))
    return operands


def write_query(graph, jars, sources, operands, *, proposals=None, reuse_snapshot=False):
    def records(kind, items):
        return "".join("\t".join(map(str, (kind, i, *item))) + "\n" for i, item in enumerate(items))

    proposed_sites = [(*endpoint, site["column"], site["owner"]) if "library" in site else endpoint
                      for endpoint, site in (proposals or {}).items()]
    (graph / "endpoints.tsv").write_text(records("source", sources) + records("sink", operands)
                                        + records("proposal", proposed_sites), encoding="utf-8")
    template = Path(__file__).with_name("path_slice.sc").read_text(encoding="utf-8")
    load = 'importCpg("/work/snapshot.bin", "snapshot")' if reuse_snapshot else snapshot_import(jars)
    (graph / "slice.sc").write_text(template.replace("{SNAPSHOT_IMPORT}", load)
                                   .replace("{PATH_LIMIT}", str(PATH_LIMIT)), encoding="utf-8")


def parse_query(output, sources, operands, *, channel="PATH_FLOW", matched_endpoints=None):
    matches, sinks, counts = {}, {}, {}
    paths = defaultdict(list)
    for line in output.splitlines():
        if not line.startswith(channel + "\t"):
            continue
        _, kind, *fields = line.split("\t")
        if kind == "NODE":
            target, rank, source, file, line, method, node = fields
            paths[int(target), int(rank)].append((int(source), file, int(line), method, node))
            continue
        index, *numbers = map(int, fields)
        table = {"SOURCE": matches, "SINK": sinks, "COUNT": counts}[kind]
        if len(numbers) != (2 if kind == "SINK" else 1) or index in table or any(n < 0 for n in numbers):
            raise ValueError("Malformed or duplicate Joern endpoint result.")
        table[index] = tuple(numbers)
    if set(matches) != set(range(len(sources))) or set(sinks) != set(range(len(operands))):
        raise ValueError("Joern did not report all requested endpoints.")
    verified_sources = {i for i, count in matches.items() if count == (1,)}
    expected = {i for i, counts in sinks.items() if counts == (1, 1)} if verified_sources else set()
    if counts.keys() != expected or any(n[0] > PATH_LIMIT + 1 for n in counts.values()):
        raise ValueError("Joern returned inconsistent candidate counts.")
    if paths.keys() != {(i, j) for i, n in counts.items() for j in range(min(n[0], PATH_LIMIT))}:
        raise ValueError("Joern candidate paths lack node locations.")
    results = {}
    for i, operand in enumerate(operands):
        total, = counts.get(i, (0,))
        candidates = []
        for j in range(min(total, PATH_LIMIT)):
            nodes = paths[i, j]
            source_id, file, line, _, kind = nodes[0]
            if (source_id not in verified_sources or (file, line) != sources[source_id][:2] or kind != "Call"
                    or any(node[0] != source_id for node in nodes)):
                raise ValueError("Joern path does not start at its typed input call.")
            candidates.append((sources[source_id], nodes))
        status = "no_candidate_path"
        if sinks[i] != (1, 1):
            status = "operand_not_unique_in_cpg"
        elif not verified_sources:
            status = "no_matched_http_read"
        elif candidates:
            status = "candidate_paths"
        results[operand] = {"status": status, "search_limit_hit": total > PATH_LIMIT, "candidates": candidates}
    if matched_endpoints is not None:
        matched_endpoints.update(sources[i] for i in verified_sources)
    return results, len(verified_sources)


def path_build_sites(indexed):
    sites = defaultdict(list)
    for (path, _, _), locations in indexed.items():
        for location in locations:
            if (location["role"] in PATH_BUILD_ROLES
                    and 0 <= location["end_line"] - location["line"] < MAX_PATH_CONTEXT_LINES):
                sites[path].append(location)
    return sites


def select_steps(steps, build_sites):
    """Reserve space for the value change, the caller, and endpoint preparation."""
    roles = [step.get("java_collection_operation_at_line", "") for step in steps]
    read = next((i for i in reversed(range(len(steps))) if roles[i] in {"list_get_by_index", "map_get_by_key"}), None)
    prior = None
    if read is not None:
        related = {"list_remove_index", "list_append"} if roles[read] == "list_get_by_index" else {"map_put_for_key"}
        current = steps[read]
        prior = min((i for i in range(read) if roles[i] in related
                     and (steps[i]["path"], steps[i]["method"]) == (current["path"], current["method"])),
                    key=lambda i: (COLLECTION_STEP_PRIORITY[roles[i]], -i), default=None)

    transfers = [i for i in range(1, len(steps)) if steps[i]["node_type"] == "Call"
                 and steps[i - 1]["node_type"] in {"Return", "MethodReturn"}
                 and (steps[i]["path"], steps[i]["method"]) != (steps[i - 1]["path"], steps[i - 1]["method"])]
    helper = transfers[-1] if transfers else None
    region_start = helper + 1 if helper is not None else 0
    construction = max(((i, site) for i in range(region_start, len(steps))
                        for site in build_sites.get(steps[i]["path"], ())
                        if site["line"] <= steps[i]["line"] <= site["end_line"]),
                       key=lambda pair: (pair[1]["end_line"] > pair[1]["line"], pair[0]), default=None)
    prepare = (construction[0] if construction else
               next((i for i in reversed(range(region_start, len(steps))) if steps[i]["node_type"] == "Call"), None))
    returned = next((i for i in reversed(range(helper or 0)) if steps[i]["node_type"] == "Return"), None)
    entry = transfers[0] if len(transfers) > 1 else next((i for i, step in enumerate(steps)
                                                        if step["node_type"] == "Call"), None)
    chosen = dict.fromkeys(i for i in (read, prior, helper, prepare, returned, entry) if i is not None)
    fallback = sorted(range(len(steps)), key=lambda i: (
        COLLECTION_STEP_PRIORITY.get(roles[i], 3), NODE_PRIORITY.get(steps[i]["node_type"], 2), i,
    ))
    for i in fallback:
        if len(chosen) == DISPLAY_STEPS:
            break
        chosen.setdefault(i, None)

    context = None
    if helper is not None:
        steps[helper]["route_role"] = "helper_transfer"
    if construction:
        i, site = construction
        steps[i]["route_role"] = "path_construction_context"
        context = {"path": steps[i]["path"], "line": site["line"], "end_line": site["end_line"],
                   "owner": site["owner"], "method": site["method"], "role": site["role"]}
    return [steps[i] for i in sorted(chosen)], context


def compact_steps(nodes, code, collection_steps, build_sites=None):
    first, last = 1, len(nodes) - 1
    while first < last and nodes[first][1:3] == nodes[0][1:3]:
        first += 1
    while first < last and nodes[last - 1][1:3] == nodes[-1][1:3]:
        last -= 1
    steps, missing = [], 0
    for _, path, line, method, kind in nodes[first:last]:
        if path not in code or not 1 <= line <= len(code[path]) or not code[path][line - 1].strip():
            missing += 1
            continue
        step = {"path": path, "line": line, "method": method, "node_type": kind}
        roles = collection_steps.get((path, line), ())
        if len(roles) == 1:
            step["java_collection_operation_at_line"], = roles
        if not steps or (path, line) != (steps[-1]["path"], steps[-1]["line"]):
            steps.append(step)
        elif NODE_PRIORITY.get(kind, 2) < NODE_PRIORITY.get(steps[-1]["node_type"], 2):
            steps[-1] = step
    extra = max(0, len(steps) - DISPLAY_STEPS)
    steps, context = select_steps(steps, build_sites or {})
    return steps, extra, missing, context


def operand_value_view(origin, facts, code, reference):
    steps, guards, header_flow, helper_branches, boundary = [], [], [], [], []
    for file, line, _, role in facts:
        if role in {"excluded_branch", "excluded_helper_branch"}:
            continue
        source_line = code[file][line - 1].strip()
        if not source_line:
            continue
        ref = reference(file, line)
        step = {**ref, "role": role}
        if role.startswith("path_boundary_"):
            boundary.append(step)
            continue
        steps.append(step)
        if role == "header_availability_guard_true":
            guards.append({**ref, "code": source_line})
        elif role in HEADER_FLOW_ROLES:
            header_flow.append(step)
        elif role in HELPER_DECISIONS:
            helper_branches.append({**ref, "decision": HELPER_DECISIONS[role], "code": source_line})
    roles = {step["role"] for step in steps}
    value = {"origin": origin, "meaning": OPERAND_MEANINGS[origin], "steps": steps}
    if boundary:
        real = any(step["role"] == "path_boundary_real_check" for step in boundary)
        value["directory_check"] = {
            "status": "checked_real_path_prefix" if real else "checked_lexical_path_prefix",
            "finding": (
                "Nhánh tới thao tác yêu cầu Path.startsWith(Path) trên giá trị đã gọi toRealPath và thư mục gốc. "
                "Phân tích tĩnh giới hạn ở giá trị đã kiểm tra tại thời điểm đó."
                if real else
                "Nhánh tới thao tác yêu cầu Path.startsWith(Path) trên giá trị đã normalize và thư mục gốc. "
                "Đây là kiểm tra theo thành phần đường dẫn; việc phân giải liên kết cần căn cứ riêng."
            ),
            "references": boundary,
        }
    elif origin in {"external_input_in_expression", "possible_external_input_in_expression"}:
        uri_steps = [step for step in steps if step["role"] == "external_uri_path_component"]
        if uri_steps:
            value["directory_check"] = {
                "status": "construction_only_in_trace",
                "finding": "Bước dựng thành phần đường dẫn URI chỉ ghép các giá trị. "
                           "Luồng đã xác minh chưa có kiểm tra giới hạn thư mục gắn với đối số tại thao tác tệp.",
                "references": uri_steps,
            }
    if (origin in {"external_input_in_expression", "possible_external_input_in_expression"}
            and "http_parameter_array_element" in roles
            and roles.intersection({"http_parameter_map", "http_parameter_values"})):
        value["request_parameter_route"] = {
            "scope": "On a modeled branch where the request parameter array element can be read successfully.",
            "finding": "Java follows the parameter value into the verified file operand. "
                       "Directory containment requires separate evidence.",
        }
    if (origin in {"external_input_in_expression", "possible_external_input_in_expression"}
            and {"http_header_names", "header_name_element", "header_name_selected_assignment"} <= roles):
        value["request_header_name_route"] = {
            "scope": "Only on the modeled normal exit after the header-name assignment and break.",
            "finding": "Trên nhánh có phần tử thỏa điều kiện trong vòng lặp, Java lần được tên header đến "
                       "đúng đối số tệp. Trường hợp không chọn được phần tử vẫn có giá trị dự phòng.",
            "references": [step for step in steps if step["role"] == "http_header_names"
                           or step["role"].startswith("header_name_")],
        }
    if "helper_return" in roles and any(role.startswith("actual_argument_") for role in roles):
        value["verified_helper_dependency"] = (
            "The modeled helper return carries a value from the listed actual argument at the call site."
        )
    if "verified_dispatch_return" in roles:
        value["resolved_dispatch"] = {
            "scope": "Only implementations verified in the source snapshot and its pinned resource settings.",
            "finding": "Java followed the return from each modeled receiver type using the actual arguments. "
                       "A factory selection does not itself classify the file warning.",
            "references": [step for step in steps if step["role"] in {
                "factory_call", "factory_return_target", "factory_resource_target", "factory_reflective_class",
                "verified_dispatch_return", "dispatch_target_method", "helper_return",
            } or step["role"].startswith("actual_argument_")],
        }
    flow_roles = Counter(step["role"] for step in header_flow)
    if len(guards) == 1 and flow_roles["http_header_enumeration"] == flow_roles["header_element_from_receiver"] == 1:
        value["meaning"] = "Java verified an HTTP-to-operand route for the request branch described below."
        value["request_input_branch"] = {
            "condition": "The checked header enumeration has an element on this branch.",
            "guards_true": guards,
            "input_steps": header_flow,
        }
        if helper_branches:
            value["resolved_helper_branches"] = {
                "scope": "Java resolved these decisions within the helper for this call.",
                "decisions": helper_branches,
                "return_sites": [step for step in steps if step["role"] == "helper_return"],
            }
        grouped = HEADER_FLOW_ROLES | set(HELPER_DECISIONS) | {"header_availability_guard_true"}
        value["steps"] = [step for step in steps if step["role"] not in grouped]
    return value


def same_method_operand_lines(row, target):
    """Return typed same-method producer lines for this exact file operand."""
    uses = row["java_evidence"].get("same_method_path_use", {}).get("uses", [])
    for use in uses:
        operation = use["operation"]
        if (operation["line"], operation["owner"], operation["method"], use["path_input"]) == (
            target["api_line"], target["owner"], target["method"], target["path_input"],
        ):
            return use["evidence_lines"]
    return []


def bundle(row, operands, traces, indexed, code, hashes, *, audit=None, collection_steps=None, build_sites=None):
    main_file = row["source"]["path"]
    file_ids = {main_file: "F0"}
    visible = defaultdict(set)

    def reference(path, line, **fields):
        if path not in file_ids:
            file_ids[path] = f"F{len(file_ids)}"
        visible[path].add(line)
        return {"file_id": file_ids[path], "line": line, **fields}

    reports = []
    remaining_paths = DISPLAY_PATHS
    # Reserve room for a second operand when the warning has multiple operations.
    for key, target, *proofs in operands:
        trace = traces[key]
        origin_at_operand, facts = proofs[0] if proofs and proofs[0] else (None, [])
        if origin_at_operand is not None:
            value = operand_value_view(origin_at_operand, facts, code, reference)
            shown = {step["line"] for step in value["steps"] if step["file_id"] == "F0"} | {target["api_line"]}
            transfer = [n for n in same_method_operand_lines(row, target)
                        if n not in shown and 1 <= n <= len(code[main_file]) and code[main_file][n - 1].strip()]
            if transfer:
                value["same_method_file_value_transfer"] = [reference(main_file, n) for n in transfer]
            target = {**target, "java_operand_value": value}
        paths, seen = [], set()
        kept = []
        for origin, nodes in trace["candidates"]:
            excluded = sorted({line for _, file, line, _, _ in nodes
                               if file == main_file and any(f == file and start <= line <= end and role == "excluded_branch"
                                                             for f, start, end, role in facts)})
            configuration_read = any(
                fact[3] in {"jvm_working_directory", "static_final_initializer"}
                and any(file == fact[0] and line == fact[1] for _, file, line, _, _ in nodes)
                for fact in facts
            )
            reason = ("verified_excluded_branch" if excluded else
                      "verified_fixed_operand" if origin_at_operand == "fixed_value" else
                      "verified_configuration_operand" if origin_at_operand == "configuration_value"
                      and not configuration_read and all(line > 0 for _, _, line, _, _ in nodes) else None)
            if reason:
                audit.append({"issue_id": row["alert"]["issue_id"], "target": key[:4], "reason": reason,
                              "source": origin, "excluded_lines": excluded, "nodes": nodes})
            else:
                kept.append((origin, nodes))
        for origin, nodes in kept:
            if remaining_paths == 0:
                break
            steps, omitted, missing, context = compact_steps(nodes, code, collection_steps or {}, build_sites)
            signature = (origin, tuple((s["path"], s["line"]) for s in steps))
            if signature in seen:
                continue
            seen.add(signature)
            site, = indexed[origin]
            path = {
                "source": reference(origin[0], origin[1], owner=site["owner"], method=site["method"],
                                    parameters=site["parameters"]),
                "steps": [reference(**step) for step in steps],
                "omitted_steps": omitted, "unlocated_nodes": missing,
            }
            if "candidate_id" in site:
                path["source"].update(semantic_status="qwen_source_candidate", candidate_id=site["candidate_id"])
                if library := site.get("library"):
                    path["source"]["library"] = {
                        "contract": library["contract"], "origin": library["origin"],
                        "binding": reference(origin[0], library["origin_line"]),
                    }
            if context:
                name, start, end = context["path"], context["line"], context["end_line"]
                visible[name].update(range(start, end + 1))
                path["java_source_context"] = reference(name, start, end_line=end, owner=context["owner"],
                                                       method=context["method"], role=context["role"])
            paths.append(path)
            remaining_paths -= 1
            if len(paths) >= (1 if len(operands) > 1 else DISPLAY_PATHS):
                break
        status = "all_candidates_conflict_with_java_evidence" if not kept and trace["candidates"] else trace["status"]
        reports.append({"target": {**target, "file_id": "F0"}, "status": status,
                        "search_limit_hit": trace["search_limit_hit"], "paths": paths})
    snippets = []
    for name in file_ids:
        if file_ids[name] == "F0":
            continue
        neighbors = set(chain.from_iterable(range(max(1, n - 1), min(len(code[name]), n + 1) + 1)
                                            for n in visible[name]))
        snippets.append({"file_id": file_ids[name], "path": name, "sha256": hashes[name],
                         "excerpt": {str(n): code[name][n - 1] for n in sorted(neighbors) if code[name][n - 1].strip()}})
    return {"operations": reports,
            "unverified_operand_count": len(row["java_evidence"].get("same_method_path_use", {}).get("uses", []))
            - len(operands), "files": snippets}
