"""Map bounded CPG excerpts to selectable context for a Java-backed review."""

from .command_path_review import INDEPENDENT_ORIGINS
from .command_review_proof import VALUE_STEP, locations, proof_roles, source_line, value_check_refs


JOERN_CARD_KIND = "joern_candidate"
MAX_CARDS = 3
MAX_STEPS = 5
MAX_LINE_CHARS = 300


def joern_status(joern):
    status = joern["status"]
    operands = joern["operands"]
    if any(operand["candidates"] for operand in operands):
        return "candidate_paths"
    if status != "queried":
        return status
    if any(operand["status"] == "no_candidate_path" for operand in operands):
        return "no_candidate_path"
    statuses = {operand["status"] for operand in operands}
    return next(iter(statuses)) if len(statuses) == 1 else "operands_unresolved"


def source_view(file):
    return {"file_id": file["file_id"], "path": file["path"], "numbered_source": "\n".join(
        f"{file['file_id']}:{n} {line.strip()}" for n, line in enumerate(file["lines"], 1) if line.strip())}


def same_operand(path, operand):
    sink = path["Sink"]
    return (sink["line"] == operand["api_line"] and sink["operand_index"] == operand["operand_index"]
            and ("argv_index" not in operand or sink["argv_index"] == operand["argv_index"]))


def crosscheck_value(row, operand, related, cards):
    """Keep unresolved candidates distinct from a value Java proves independent of input."""
    scope = {"argv_index": operand["argv_index"]} if "argv_index" in operand else {"scope": "whole_java_argument"}
    if related:
        return {"status": "matching_source_and_operand", **scope,
                "java_path_ids": [path["path_id"] for path in related]}, []
    context = row["review_context"]
    paths = [path for path in context["paths"] if same_operand(path, operand)]
    files = locations(row)
    # Path omissions or an unresolved value at any slot prevent a claim about the whole argument.
    complete = bool(paths) and not context.get("omitted_value_paths") and all(
        path["value_origin"] in INDEPENDENT_ORIGINS
        and all(any(source_line(files, ref) for ref in group) for group in proof_roles(row, path).values())
        for path in paths)
    path_ids = {path["path_id"] for path in paths}
    matching_cards = {key: card for key, card in cards.items() if card["path_id"] in path_ids}
    if complete and matching_cards:
        if refs := value_check_refs(matching_cards.values()):
            return {"status": "conflicts_with_verified_java_value", **scope,
                    "java_evidence_ids": list(matching_cards), "java_path_ids": sorted(path_ids)}, refs
    return {"status": "java_link_unverified", **scope}, []


def joern_cards(row, assessed, paths, *, java_cards=None):
    """A CPG card identifies an argument reachability candidate and its shown code."""
    originals = {file["path"]: file for file in (row["source"], *row["helpers"])}
    files = {file["path"]: file for file in (assessed["source"], *assessed["helpers"])}
    by_id = {file["file_id"]: path for path, file in originals.items()}
    next_id = max(int(fid[1:]) for fid in by_id) + 1
    candidates = []
    for operand in row["joern"]["operands"]:
        sink_path = operand["path"]
        for candidate in operand["candidates"]:
            source = candidate["source"]
            origin = source["path"], source["line"]
            sink = sink_path, operand["argument_line"]
            api = sink_path, operand["api_line"]
            nodes = {(node["path"], node["line"]): node for node in candidate["nodes"]
                     if node.get("code") and len(node["code"]) <= MAX_LINE_CHARS}
            for (path, line), node in list(nodes.items()):
                original = originals.get(path, {}).get("lines", [])
                if 1 <= line <= len(original) and original[line - 1].strip() not in ("", node["code"]):
                    del nodes[path, line]
            for location in (sink, api):
                lines = row["source"]["lines"]
                if location[0] == row["source"]["path"] and 1 <= location[1] <= len(lines):
                    code = lines[location[1] - 1].strip()
                    if code and len(code) <= MAX_LINE_CHARS:
                        nodes[location] = {**nodes.get(location, {}), "code": code}
            if not all(point in nodes for point in (origin, sink, api)):
                continue
            related = [path for path in paths if same_operand(path, operand)
                       and any((by_id[ref["file_id"]], ref["line"]) == origin for ref in path["Source"])]
            shared = {(by_id[ref["file_id"]], ref["line"]) for path in related for ref in path["Steps"]}
            intermediate = [point for point in nodes if point not in {origin, sink, api}]
            ranked = sorted(intermediate, key=lambda point: (
                point not in shared, not VALUE_STEP.search(nodes[point]["code"]),
                nodes[point].get("node_type") not in {"Call", "Return"}))
            kept = set(ranked[:MAX_STEPS])
            steps = [point for point in intermediate if point in kept]
            candidates.append((operand, source, related, steps, nodes, origin, sink, api))

    def show(point, nodes):
        nonlocal next_id
        path, line = point
        source = originals.get(path)
        if path not in files:
            fid = source["file_id"] if source else f"F{next_id}"
            if not source:
                next_id += 1
            file = files[path] = {"file_id": fid, "path": path, "lines": []}
            assessed["helpers"].append(file)
        file = files[path]
        if line > len(file["lines"]):
            file["lines"].extend([""] * (line - len(file["lines"])))
        if not file["lines"][line - 1].strip():
            file["lines"][line - 1] = nodes[point]["code"]
        return {"file_id": file["file_id"], "line": line}

    cards, shown_operands = {}, set()
    candidates.sort(key=lambda item: (not item[2], item[0]["role"] == "working_directory"))
    for operand, source, related, steps, nodes, origin, sink, api in candidates:
        index = operand["joern_argument_index"]
        if index in shown_operands:
            continue
        refs = {"joern_source": [show(origin, nodes)], "joern_steps": [show(point, nodes) for point in steps],
                "joern_operand": [show(sink, nodes)], "process_api": [show(api, nodes)]}
        card = {"kind": JOERN_CARD_KIND, "references": refs, "source_api": source["name"],
                "operand_position": {key: operand[key] for key in (
                    "api", "role", "joern_argument_index", "operand_index", "argv_index") if key in operand},
                "java_path_ids_same_source_and_operand": [path["path_id"] for path in related]}
        if "process_start_line" in operand:
            card["java_verified_process_start_line"] = operand["process_start_line"]
        if operand["role"] == "environment":
            card["scope"] = "Joern reaches the envp argument. Child use requires separate Java evidence."
        elif operand["role"] == "command_vector" and "argv_index" not in operand:
            card["scope"] = "Joern reaches the whole command argument. Java determines the effective argv element."
        if java_cards is not None:
            card["java_crosscheck"], check_refs = crosscheck_value(row, operand, related, java_cards)
            if check_refs:
                refs["java_value_check"] = check_refs
        cards[f"J{len(cards) + 1}"] = card
        shown_operands.add(index)
        if len(cards) == MAX_CARDS:
            break
    return cards
