"""Read saved predictions and reconstruct the evidence shown in each request."""

from collections import Counter
import json
from pathlib import Path
import re

from analyzers.path_traversal.evidence.path_citation_audit import check_citations
from common.ollama_review import VERDICTS, decode_response, digest

CATEGORIES = {"CWE-89": "SQL Injection", "CWE-22": "Path Traversal", "CWE-78": "Command Injection"}
COMMAND_STAGES = ("baseline", "iris-contextual", "A", "B")
CITATION_VERSION = "path-citation-selection-v2"
RUN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
NUMBERED_LINE = re.compile(r"(F\d+):([1-9]\d*)(?: (.*))?")
OUTCOMES = {"TP": "Cảnh báo đúng, Qwen giữ", "TN": "Cảnh báo nhầm, Qwen loại",
            "FP": "Cảnh báo nhầm, Qwen giữ", "FN": "Cảnh báo đúng, Qwen loại"}


def artifact(directory, *parts):
    """Only read regular files inside the chosen run."""
    try:
        path = directory.joinpath(*parts).resolve()
        if path.is_relative_to(directory) and path.is_file():
            return path
    except (OSError, RuntimeError):
        pass


def read_object(path):
    if path is None:
        return {}
    try:
        result = json.loads(path.read_text(encoding="utf-8"))
        return result if isinstance(result, dict) else {}
    except (OSError, ValueError):
        return {}


def run_info(root, name):
    parts = name.split("/")
    if (not all(RUN_NAME.fullmatch(part) for part in parts) or len(parts) > 2
            or (len(parts) == 2 and parts[1] not in COMMAND_STAGES)):
        return None
    directory = root.joinpath(*parts)
    if (root / parts[0]).is_symlink() or directory.is_symlink() or not directory.is_dir():
        return None
    if len(parts) == 2 and parts[1] == "B":
        if trial := path_trial_info(root, parts[0], directory):
            return trial
    manifest_path = artifact(directory, "llm", "manifest.json")
    manifest = read_object(manifest_path)
    citation_review = False
    if manifest_path is None and len(parts) == 1:
        candidate = artifact(directory, "manifest.json")
        data = read_object(candidate)
        if data.get("version") == CITATION_VERSION:
            manifest_path, manifest = candidate, data
            citation_review = True
    cases = manifest.get("cases")
    if manifest.get("mode") != "ollama" or not isinstance(cases, list) or not cases:
        return None
    keys = set()
    categories = set()
    for item in cases:
        if not isinstance(item, dict) or not isinstance(item.get("alert"), dict):
            return None
        key, alert = item.get("issue_id"), item["alert"]
        if not isinstance(key, str) or key in keys:
            return None
        cwe = alert.get("cwe")
        if cwe not in CATEGORIES:
            return None
        keys.add(key)
        categories.add(cwe)
    if len(categories) != 1:
        return None
    cwe = categories.pop()
    if (citation_review and cwe != "CWE-22") or (len(parts) == 2 and cwe != "CWE-78"):
        return None
    case_directory = manifest_path.parent
    return {
        "name": name, "directory": directory, "cwe": cwe, "category": CATEGORIES[cwe],
        "case_directory": case_directory, "citation_review": citation_review,
        "updated": manifest_path.stat().st_mtime, "manifest": manifest,
        "total": len(cases),
        "saved": sum(path is not None for _, _, path in case_files(case_directory, cases)),
    }


def list_runs(root):
    if not root.is_dir():
        return []
    names = (name for path in root.iterdir() for name in (
        path.name, *(f"{path.name}/{stage}" for stage in COMMAND_STAGES),
    ))
    return sorted(
        (run for name in names if (run := run_info(root, name))),
        key=lambda run: (run["updated"], run["name"]), reverse=True,
    )


def case_files(directory, items):
    for number, item in enumerate(items, 1):
        yield number, item, artifact(directory, f"case-{number:04d}.json")


def path_trial_info(root, parent, directory):
    """A Path Traversal B run stores responses only for changed requests."""
    baseline = run_info(root, parent)
    if not baseline or baseline["cwe"] != "CWE-22" or baseline["citation_review"]:
        return None
    original = baseline["manifest"]
    report_path = artifact(directory, "comparison.json")
    report = read_object(report_path)
    before = read_object(artifact(baseline["directory"], "summary.json"))
    if report_path and (not before or report.get("A") != before or not isinstance(report.get("B"), dict)):
        return None
    delta_path = artifact(directory, "llm-changed", "manifest.json")
    if not delta_path and (not report or report.get("new_verdict_calls") != []):
        return None

    delta = read_object(delta_path)
    changed = {}
    if delta_path:
        keys = ("analysis_id", "model_digest", "prompt_sha256", "schema_sha256", "evidence_layout", "options")
        if (delta.get("mode") != "ollama" or not isinstance(delta.get("cases"), list)
                or any(not original.get(key) or delta.get(key) != original[key] for key in keys)):
            return None
        by_id = {item["issue_id"]: item for item in original["cases"]}
        for number, item in enumerate(delta["cases"], 1):
            if not isinstance(item, dict) or not isinstance(item.get("issue_id"), str):
                return None
            key = item["issue_id"]
            base = by_id.get(key)
            if (not base or key in changed or item.get("alert") != base["alert"]
                    or item.get("source") != base.get("source")
                    or not isinstance(item.get("request_sha256"), str)):
                return None
            changed[key] = (number, item)
    if report_path and sorted(changed) != report.get("new_verdict_calls"):
        return None
    items = [changed[item["issue_id"]][1] if item["issue_id"] in changed else item for item in original["cases"]]
    run = {
        **baseline, "name": f"{parent}/B", "directory": directory,
        "reference_directory": baseline["directory"], "path_trial": True, "changed_cases": changed,
        "manifest": {**original, **delta, "cases": items},
        "updated": (report_path or delta_path).stat().st_mtime,
    }
    return {**run, "saved": sum(path is not None for _, _, path in run_case_files(run))}


def run_case_files(run):
    for number, item, path in case_files(run["case_directory"], run["manifest"]["cases"]):
        if changed := run.get("changed_cases", {}).get(item["issue_id"]):
            path = artifact(run["directory"], "llm-changed", f"case-{changed[0]:04d}.json")
        yield number, item, path


def matching_request(result, item):
    request = result.get("request")
    return (
        isinstance(request, dict)
        and result.get("issue_id") == item["issue_id"]
        and digest(request) == item.get("request_sha256")
    )


def citation_source_name(root, run):
    value = run["manifest"].get("source_review")
    evidence_hash = run["manifest"].get("evidence_sha256")
    if not isinstance(value, str) or not isinstance(evidence_hash, str) or not evidence_hash:
        return None
    source = Path(value)
    if source.name == "llm" and (original := run_info(root, source.parent.name)):
        manifest = original["manifest"]
        if (original["cwe"] == run["cwe"] and not original["citation_review"]
                and manifest.get("evidence_sha256") == evidence_hash):
            return original["name"]
    return None


def citation_progress(run):
    states = Counter()
    for _, item, path in case_files(run["case_directory"], run["manifest"]["cases"]):
        if path is None:
            states["pending"] += 1
            continue
        result = read_object(path)
        selection = result.get("citation_selection")
        if (not matching_request(result, item) or result.get("error") or not isinstance(selection, dict)
                or type(selection.get("cited_roles")) is not int or type(selection.get("required_roles")) is not int
                or not 0 <= selection["cited_roles"] <= selection["required_roles"] or not selection["required_roles"]):
            states["error"] += 1
        elif selection["cited_roles"] == selection["required_roles"]:
            states["complete"] += 1
        else:
            states["incomplete"] += 1
    return states


def reference_rows(directory, summary):
    report = read_object(artifact(directory, "cases.json"))
    comparison = read_object(artifact(directory, "comparison.json"))
    main_rows = summary.get("cases")
    rows = [*(comparison.get("cases") or []), *(main_rows if isinstance(main_rows, list) else []),
            *(summary.get("changed_cases") or []),
            *((summary.get("qwen") or {}).get("cases") or []),
            *(report.get("warnings") or [])]
    references = {row["issue_id"]: row for row in rows
                  if isinstance(row, dict) and isinstance(row.get("issue_id"), str)
                  and type(row.get("reference_vulnerability")) is bool}
    for key, row in read_object(artifact(directory, "reference-by-issue.json")).items():
        if (isinstance(row, dict) and row.get("expected") in ("LIKELY_TP", "LIKELY_FP")
                and isinstance(row.get("path"), str) and type(row.get("line")) is int):
            references[key] = {**row, "reference_vulnerability": row["expected"] == "LIKELY_TP"}
    return references


def load_cases(run):
    directory = run["directory"]
    summary = read_object(artifact(directory, "summary.json"))
    if run.get("path_trial"):
        summary = read_object(artifact(directory, "comparison.json")).get("B") or {}
    references = reference_rows(run.get("reference_directory", directory), summary)
    cases = []
    for number, item, path in run_case_files(run):
        result = read_object(path)
        valid_request = matching_request(result, item)
        assessment = {}
        if path is None:
            status = "pending"
        elif not valid_request or result.get("error"):
            status = "error"
        else:
            assessment = result.get("assessment") or {}
            status = assessment.get("verdict")
            if status not in VERDICTS:
                status, assessment = "error", {}
        alert = item["alert"]
        component = alert.get("component", "")
        ref = references.get(item["issue_id"], {})
        reference = ref.get("reference_vulnerability")
        if (ref.get("request_sha256") not in (None, item.get("request_sha256"))
                or ref.get("component", component) != component
                or (ref.get("expected") in ("LIKELY_TP", "LIKELY_FP")
                    and (ref.get("path") != component.split(":", 1)[-1]
                         or ref.get("line") != alert.get("start_line")))):
            reference = None
        outcome = None
        if reference is not None and status in {"LIKELY_TP", "LIKELY_FP"}:
            keep = status == "LIKELY_TP"
            outcome = ("T" if keep == reference else "F") + ("P" if keep else "N")
        cases.append({
            "number": number, "item": item, "alert": alert, "key": item["issue_id"],
            "file": component.split(":", 1)[-1], "name": Path(component).name.split(":")[-1],
            "status": status, "assessment": assessment, "reference": reference,
            "outcome": outcome, "outcome_label": OUTCOMES.get(outcome),
            "result": result if valid_request else {},
        })
    return cases, summary


def warning_scope(run):
    return {item["issue_id"]: (item["alert"], item.get("source"))
            for item in run["manifest"]["cases"]}


def totals(cases, summary):
    counts = Counter(case["status"] for case in cases)
    graded = sum(case["reference"] is not None for case in cases)
    correct = sum(case["outcome"] in {"TP", "TN"} for case in cases) if graded else None
    qwen = summary.get("qwen") or summary.get("after") or {}
    if correct is None and qwen.get("warnings", len(cases)) == len(cases) and type(qwen.get("correct")) is int:
        correct = qwen["correct"]
    return {
        "counts": counts, "answered": sum(counts[v] for v in VERDICTS),
        "correct": correct, "reference_count": graded, "saved": len(cases) - counts["pending"],
    }


def prompt_for(run, case):
    result = case["result"]
    if not result and case["status"] == "pending":
        name = f"case-{case['number']:04d}.json"
        dry_run = read_object(artifact(run["directory"], "dry-run", name))
        if matching_request(dry_run, case["item"]):
            result = dry_run
    try:
        prompt = json.loads(result["request"]["prompt"])
    except (KeyError, TypeError, ValueError):
        return {}
    return prompt if isinstance(prompt, dict) else {}


def citation_audit_for(case, prompt):
    if not case or case["alert"]["cwe"] != "CWE-22" or not prompt:
        return None
    try:
        response = decode_response(case["result"])
        if response["verdict"] != case["status"]:
            return None
        return check_citations(prompt, response)
    except (AttributeError, KeyError, TypeError, ValueError):
        return None


def sql_excerpts(value):
    """Find numbered source snippets in the SQL evidence sections."""
    if isinstance(value, str):
        match = NUMBERED_LINE.fullmatch(value)
        if match and match[3]:
            yield match[1], int(match[2]), match[3]
    elif isinstance(value, dict):
        file_id, line, code = value.get("file_id"), value.get("line"), value.get("code")
        if isinstance(file_id, str) and type(line) is int and isinstance(code, str):
            yield file_id, line, code
        for child in value.values():
            yield from sql_excerpts(child)
    elif isinstance(value, list):
        for child in value:
            yield from sql_excerpts(child)


def request_sources(prompt):
    excerpts = {}
    for file_id, line, code in sql_excerpts(prompt.get("selected_evidence", {})):
        excerpts.setdefault(file_id, {}).setdefault(line, code)
    sources = []
    for file in prompt.get("files", []):
        file_id = file.get("file_id", "")
        if not re.fullmatch(r"F\d+", file_id):
            continue
        lines = excerpts.get(file_id, {}).copy()
        lines.update({n: code for n, code in enumerate(file.get("lines", []), 1) if code.strip()})
        lines.update({n: code for fid, n, code in sql_excerpts(file.get("numbered_source", "").splitlines())
                      if fid == file_id})
        sources.append({"id": file_id, "path": file.get("path", ""), "lines": sorted(lines.items())})
    return sources


def sql_location(node):
    if isinstance(node, str):
        node = {"code": node}
    text = node.get("anchor") or node.get("code")
    match = NUMBERED_LINE.fullmatch(text) if isinstance(text, str) else None
    return {
        "file_id": match[1] if match else None,
        "line": int(match[2]) if match else None,
        "label": node.get("verified_api") or node.get("method") or node.get("node_kind"),
    }


def sql_path(path):
    if "source_line" in path:
        lines = [path["source_line"], *path.get("intermediate_lines", []), path.get("sql_argument_line")]
        return [{"file_id": "F0", "line": n} for n in lines]
    nodes = [path.get("Source") or {}, *path.get("Steps", []), path.get("Sink") or {}]
    return [sql_location(node) for node in nodes]


def evidence_view(prompt):
    """Keep candidate paths and Java findings in separate sections."""
    flow = prompt.get("project_flow") or {}
    selected = prompt.get("selected_evidence") or {}
    groups = []
    facts = []
    for operation in flow.get("operations", []):
        target = operation["target"]
        groups.append({
            "title": ".".join(filter(None, (target.get("owner"), target.get("method")))),
            "target": target, "role": target.get("role"), "status": operation.get("status"),
            "paths": [[path["source"], *path.get("steps", []), target] for path in operation.get("paths", [])],
            "limited": operation.get("search_limit_hit"),
        })
        if proof := target.get("java_operand_value"):
            steps = [*proof.get("steps", []),
                     *proof.get("resolved_helper_branches", {}).get("decisions", []),
                     *proof.get("request_input_branch", {}).get("input_steps", [])]
            facts.append({"title": proof.get("origin"), "text": proof.get("meaning"), "refs": steps})
    if paths := selected.get("paths"):
        groups.append({
            "title": "Đường đi tới đối số JDBC",
            "status": selected.get("path_status"),
            "paths": [sql_path(path) for path in paths],
            "limited": (selected.get("anchored_dataflow") or {}).get("search_limit_hit"),
        })
    if finding := selected.get("verified_alert_sink"):
        if isinstance(finding, dict):
            facts.append({"text": finding.get("verified_finding"), "refs": [
                *finding.get("selected_branch", []), *finding.get("value_to_jdbc", []),
                *finding.get("constant_context", []),
            ]})
        else:
            facts.append({"text": finding, "refs": []})
    if value := selected.get("anchored_dataflow", {}).get("modeled_sql_value"):
        facts.append({"title": value, "refs": []})
    for arg in selected.get("jdbc_value_evidence", {}).get("arguments", []):
        facts.append({"title": arg.get("status"), "refs": arg.get("evidence", [])})
    java = prompt.get("java_evidence") or {}
    for use in java.get("same_method_path_use", {}).get("uses", []):
        op = use["operation"]
        facts.append({
            "title": ".".join(filter(None, (op.get("owner"), op.get("method")))),
            "text": " · ".join(filter(None, (use.get("link"), use.get("origin")))),
            "refs": [{"file_id": "F0", "line": n} for n in use.get("evidence_lines", [])],
        })
    for anchor in java.get("anchors", []):
        facts.append({"title": ".".join(filter(None, (anchor.get("owner"), anchor.get("method")))),
                      "refs": [{"file_id": "F0", **anchor}]})
    if starts := java.get("start_candidates_same_receiver"):
        facts.append({"title": "Lời gọi ProcessBuilder.start() ứng viên trên cùng biến",
                      "refs": [{"file_id": "F0", **site} for site in starts]})
    return groups, facts
