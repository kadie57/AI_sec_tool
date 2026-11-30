"""Validate a proposed CWE-78 verdict against the operand paths supplied for review."""

from collections import defaultdict
import re


CONTROL_EFFECTS = {"program_selection", "interpreter_text"}
RUNTIME_EFFECTS = CONTROL_EFFECTS | {"environment"}
INDEPENDENT_ORIGINS = {"fixed_text", "pinned_program", "process_configuration"}
LIST_STEP = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\.\s*(add|remove|get)\s*\(")


def coordinate(reference):
    return reference["file_id"], reference["line"]


def verified_child_uses(path):
    return [use for use in path.get("child_environment_uses", []) if use["effect"] in CONTROL_EFFECTS]


def add_citation_guidance(context, files):
    lines = {file["file_id"]: file["lines"] for file in files}
    consumers = [ref for resource in context.get("resource_candidates", [])
                 for ref in resource["consumer_candidates"]]
    for path in context["paths"]:
        sink = path["Sink"]
        if path["value_origin"] == "http_input_in_value" and sink["effect"] == "environment":
            child_uses = [use["reference"] for use in verified_child_uses(path)]
            path["citation_guidance"] = {"environment_assignment": {"file_id": sink["file_id"],
                                                                   "line": sink["argument_line"]},
                                         "child_use_candidates": child_uses if context.get("environment_analysis") else consumers}
        if path["value_origin"] != "fixed_text":
            continue
        observed = defaultdict(lambda: defaultdict(list))
        for ref in path["Steps"]:
            fid, number = coordinate(ref)
            for receiver, action in LIST_STEP.findall(lines[fid][number-1]):
                observed[fid, receiver][action].append(ref)
        operations = []
        for steps in observed.values():
            if any(len(steps[action]) != 1 for action in ("add", "remove", "get")):
                continue
            added, removed, read = (steps[action][0] for action in ("add", "remove", "get"))
            if added["line"] < removed["line"] < read["line"]:
                operations.append({"retained_value_added": added, "list_removal": removed, "element_read": read})
        if operations:
            path["citation_guidance"] = {"fixed_list_selection": operations}


def _support(path, alert):
    return {coordinate(ref) for ref in (*path["Source"], *path["Steps"])
            if ref["file_id"] != "F0" or not alert["start_line"] <= ref["line"] <= alert["end_line"]}


def _operand(path):
    sink = path["Sink"]
    return tuple(sink.get(field) for field in ("file_id", "line", "role", "effect", "operand_index",
                                               "argv_index", "environment_index"))


def validate_paths(context, alert, response, *, infer_selection, allowed_path_ids=None, require_operand_citation=False):
    paths = {path["path_id"]: path for path in context["paths"]}
    requested = response.get("path_ids", [])
    if not isinstance(requested, list) or any(not isinstance(key, str) for key in requested):
        raise ValueError("Invalid command path ID format")

    selection_origin = "inferred_from_citations" if infer_selection else "model_supplied"

    def decision(status, reason, matches=()):
        return {"status": status, "reason": reason, "path_ids": list(matches),
                "selection": selection_origin}

    verdict = response["verdict"]
    allowed = set(paths) if allowed_path_ids is None else allowed_path_ids
    if any(key not in allowed for key in requested) or len(requested) != len(set(requested)):
        return decision("insufficient", "invalid_path_selection")
    if verdict == "UNKNOWN":
        return decision("model_unknown", "model_abstained", requested)
    if context.get("scope") == "process_builder_configuration" and not context.get("execution"):
        return decision("insufficient", "builder_start_unverified")

    cited = {coordinate(ref) for ref in response["citations"]}
    restore = not infer_selection and not requested
    selection = ({key: path for key, path in paths.items() if key in allowed}
                 if infer_selection or restore else {key: paths[key] for key in requested})
    input_paths = {key: path for key, path in paths.items() if path["value_origin"] == "http_input_in_value"}
    partial = (not paths or context.get("omitted_value_paths", 0) > 0
               or any(path["value_origin"] == "unresolved" for path in paths.values()))

    consumers = {coordinate(ref) for resource in context.get("resource_candidates", [])
                 for ref in resource.get("consumer_candidates", [])}
    strict_environment = bool(context.get("environment_analysis"))

    def child_refs(path):
        if not strict_environment:
            return consumers
        return {coordinate(use["reference"]) for use in verified_child_uses(path)}

    if verdict == "LIKELY_FP":
        controls = [key for key, path in input_paths.items()
                    if path["Sink"]["effect"] in CONTROL_EFFECTS
                    or (path["Sink"]["effect"] == "environment" and child_refs(path))]
        if controls:
            return decision("conflicted", "input_path_reaches_execution_operand", controls)
        if input_paths or partial:
            return decision("insufficient", "negative_proof_incomplete")
        witnessed = [key for key, path in selection.items()
                     if path["value_origin"] in INDEPENDENT_ORIGINS and cited & _support(path, alert)]
        if restore and witnessed:
            if len({_operand(paths[key]) for key in witnessed}) != 1:
                return decision("insufficient", "ambiguous_path_selection", witnessed)
            selection_origin = "restored_from_citations"
        return (decision("supported", "fixed_operands_supported", witnessed) if witnessed
                else decision("insufficient", "missing_fixed_operand_citation"))

    if not input_paths:
        return decision("insufficient" if partial else "conflicted",
                        "positive_without_confirmed_input_path")
    eligible = {key: path for key, path in input_paths.items() if path["Sink"]["effect"] in RUNTIME_EFFECTS}
    if not eligible:
        return decision("insufficient", "input_effect_on_execution_unverified")
    witnessed = {key: path for key, path in eligible.items()
                 if key in selection and cited & _support(path, alert)}
    if restore:
        shared = defaultdict(set)
        for path in paths.values():
            if path["value_origin"] != "http_input_in_value":
                shared[_operand(path)].update(_support(path, alert))
        witnessed = {key: path for key, path in witnessed.items()
                     if (cited & _support(path, alert)) - shared[_operand(path)]}
        if len({_operand(path) for path in witnessed.values()}) > 1:
            return decision("insufficient", "ambiguous_path_selection", witnessed)
        if witnessed:
            selection_origin = "restored_from_citations"
    if not witnessed:
        return decision("insufficient", "missing_matching_input_path_citation")

    def operand_cited(path):
        sink = path["Sink"]
        return (sink["file_id"], sink["argument_line"]) in cited

    direct = [key for key, path in witnessed.items() if path["Sink"]["effect"] in CONTROL_EFFECTS]
    cited_direct = [key for key in direct if not require_operand_citation or operand_cited(witnessed[key])]
    if cited_direct:
        return decision("supported", "execution_operand_supported", cited_direct)

    placements = [key for key, path in witnessed.items()
                  if path["Sink"]["effect"] == "environment" and operand_cited(path)]
    if not placements:
        if direct:
            return decision("insufficient", "missing_execution_operand_citation", direct)
        return decision("insufficient", "missing_environment_assignment_citation", witnessed)

    if not any(child_refs(witnessed[key]) for key in placements):
        return decision("insufficient", "environment_consumer_unverified", placements)
    matched = [key for key in placements if cited & child_refs(witnessed[key])]
    if not matched:
        return decision("insufficient", "missing_environment_consumer_citation", placements)
    return decision("supported", "environment_path_supported", matched)
