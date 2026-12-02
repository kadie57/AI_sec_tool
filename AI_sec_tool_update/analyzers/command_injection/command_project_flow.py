"""Add Joern candidates to Java-verified process operands."""

from collections import Counter
from hashlib import sha256
from pathlib import Path
import re

from common.joern_project import run_joern_script, snapshot_import, stage_classpath, stage_snapshot
from common.ollama_review import digest
from common.run_io import save_json

from ..path_traversal.evidence.path_cpg import PATH_LIMIT, parse_query
from ..sql_injection.evidence.sql_project_paths import read_servlet_sites
from .command_source_proposals import inventory as source_inventory, load_proposals


def process_operands(row):
    java = row["java_evidence"]
    if java["anchor_status"] != "one_typed_api":
        return "target_unresolved", []
    anchor, = java["anchors"]
    role = anchor["role"]
    if role == "builder_start":
        return "builder_configuration_unverified", []
    path = row["source"]["path"]
    operands = []
    argument_lines = anchor["argument_lines"]
    for index, line in enumerate(argument_lines):
        endpoint = (path, anchor["line"], anchor["method"], index + 1, anchor["owner"], len(argument_lines))
        if role.startswith("runtime_"):
            purpose = ("command_text" if role == "runtime_string_exec" else "command_vector",
                       "environment", "working_directory")[index]
            operand_index = index
            argv_index = None
        else:
            purpose = "command_vector"
            operand_index = 0
            argv_index = index if role == "builder_vector_config" and len(argument_lines) > 1 else None
        operand = {"path": path, "api": f"{anchor['owner']}.{anchor['method']}",
                   "api_line": anchor["line"], "argument_line": line, "joern_argument_index": index + 1,
                   "operand_index": operand_index, "role": purpose}
        if argv_index is not None:
            operand["argv_index"] = argv_index
        if role.startswith("runtime_"):
            operand["process_start_line"] = anchor["line"]
        else:
            start = anchor.get("effective_start_line", anchor.get("adjacent_start_line"))
            operand["process_start_line"] = (start if any(site["line"] == start
                                             for site in java.get("start_candidates_same_receiver", [])) else None)
        operands.append((endpoint, operand))
    return "no_process_operand" if not operands else "queried", operands


def write_query(graph, jars, sources, operands, proposals=(), allowed=None):
    with (graph / "endpoints.tsv").open("x", encoding="utf-8") as stream:
        for kind, endpoints in (("source", sources), ("sink", operands), ("proposal", proposals)):
            for index, endpoint in enumerate(endpoints):
                stream.write("\t".join(map(str, (kind, index, *endpoint))) + "\n")
        for sink, indices in sorted((allowed or {}).items()):
            for index in sorted(indices):
                stream.write(f"allow\t{sink}\t{index}\n")
    template = Path(__file__).with_name("command_slice.sc").read_text(encoding="utf-8")
    script = template.replace("{SNAPSHOT_IMPORT}", snapshot_import(jars)).replace("{PATH_LIMIT}", str(PATH_LIMIT))
    (graph / "slice.sc").write_text(script, encoding="utf-8")


def prepare_project_flows(rows, source_root, source_hashes, classpath, support, output, image, *,
                          propose_sources=False, proposal_labels=None, model_digest=None, include_step_text=False):
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
        raise ValueError("Use a pinned local Joern image ID of the form sha256:<64 hex digits>.")

    output.mkdir()
    project, graph = output / "project", output / "graph"
    graph.mkdir()
    files = stage_snapshot(source_root, source_hashes, project)
    helper_hashes = {}
    for path, helper in support.items():
        if not helper["java"]:
            continue
        if path in files:
            if files[path]["sha256"] != helper["sha256"]:
                raise ValueError(f"Helper differs from the scanned Java source: {path}")
            continue
        target = project / path
        target.parent.mkdir(parents=True, exist_ok=True)
        code = "\n".join(helper["lines"]) + "\n"
        with target.open("x", encoding="utf-8") as stream:
            stream.write(code)
        files[path] = {"masked_source": code, "sha256": helper["sha256"]}
        helper_hashes[path] = helper["sha256"]

    jars = stage_classpath(classpath, (), graph)
    inventory, attribution_errors = read_servlet_sites(files, project, jars, graph)

    def location(site):
        return site["path"], site["line"], site["name"]

    counts = Counter(map(location, inventory))
    sources = {location(site): site for site in inventory if counts[location(site)] == 1}
    endpoints_by_issue = {issue: process_operands(row) for issue, row in rows.items()}
    endpoints = list(dict.fromkeys(endpoint for _, operands in endpoints_by_issue.values() for endpoint, _ in operands))
    inputs, proposals, allowed = None, {}, {}
    if propose_sources or proposal_labels is not None:
        inventory_probe = output / "source-probe"
        inventory_probe.mkdir()
        provenance = {"joern_image_id": image, "model_digest": model_digest,
                      "java_files_sha256": digest({path: file["sha256"] for path, file in files.items()}),
                      "warnings_sha256": digest(rows), "classpath": [entry["sha256"] for entry in classpath]}
        inputs = source_inventory(rows, endpoints_by_issue, files, project, jars, inventory_probe, provenance)
        save_json(output / "source-inventory.json", inputs)
        if proposal_labels is not None:
            proposals = {endpoint: candidate for endpoint, candidate in load_proposals(
                inputs, proposal_labels, model_digest).items() if endpoint not in counts}
            sink_ids = {endpoint: index for index, endpoint in enumerate(endpoints)}
            for issue, (_, operands) in endpoints_by_issue.items():
                ids = set(inputs["by_alert"][issue])
                indices = {index for index, proposal in enumerate(proposals.values()) if proposal["proposal_id"] in ids}
                for endpoint, operand in operands:
                    if operand["joern_argument_index"] in inputs["unresolved_arguments"][issue]:
                        allowed.setdefault(sink_ids[endpoint], set()).update(indices)
    traces, matched, location_bound = {}, 0, set()
    proposal_traces, matched_proposals = {}, 0
    if endpoints:
        write_query(graph, jars, sources, endpoints, proposals, allowed)
        trace_output = run_joern_script(project, graph, image)
        traces, matched = parse_query(trace_output, list(sources), endpoints)
        if proposals:
            proposal_traces, matched_proposals = parse_query(
                trace_output, list(proposals), endpoints, channel="COMMAND_PROPOSAL")
        location_bound = {endpoints[int(line.split("\t")[1])] for line in trace_output.splitlines()
                          if line.startswith("COMMAND_SINK_BINDING\t")}

    source_lines = {path: item["masked_source"].splitlines() for path, item in files.items()}

    def pack(trace, inventory):
        candidates = []
        for source, nodes in trace["candidates"]:
            steps = []
            for _, path, line, method, node_type in nodes:
                lines = source_lines.get(path, ())
                if 1 <= line <= len(lines) and lines[line - 1].strip():
                    step = {"path": path, "line": line, "method": method, "node_type": node_type}
                    if include_step_text:
                        step["code"] = lines[line - 1].strip()
                    steps.append(step)
            candidates.append({"source": inventory[source], "nodes": steps})
        return candidates

    for issue, (status, operands) in endpoints_by_issue.items():
        entries = []
        ids = set(inputs["by_alert"][issue]) if inputs else set()
        for endpoint, operand in operands:
            result = traces[endpoint]
            candidates = pack(result, sources)
            has_proposals = endpoint in proposal_traces and (
                operand["joern_argument_index"] in inputs["unresolved_arguments"][issue]
                and any(proposal["proposal_id"] in ids for proposal in proposals.values())
            )
            if has_proposals:
                candidates.extend(candidate for candidate in pack(proposal_traces[endpoint], proposals)
                                  if candidate["source"]["proposal_id"] in ids)
            binding = {"binding": "java_location_and_arity"} if endpoint in location_bound else {}
            entries.append({**operand, **binding, "status": result["status"], "search_limit_hit": result["search_limit_hit"],
                            **({"proposal_status": proposal_traces[endpoint]["status"],
                                "proposal_search_limit_hit": proposal_traces[endpoint]["search_limit_hit"]}
                               if has_proposals else {}),
                            "candidates": candidates})
        rows[issue]["joern"] = {"status": status, "operands": entries}

    summary = {
        "image_id": image,
        "java_files": len(files),
        "helper_hashes": helper_hashes,
        "java_attribution_errors": attribution_errors,
        "typed_http_reads": len(inventory),
        "ambiguous_http_locations": sum(count > 1 for count in counts.values()),
        "matched_http_reads": matched,
        "warnings": len(rows),
        "warnings_with_candidates": sum(any(entry["status"] == "candidate_paths" for entry in row["joern"]["operands"])
                                        for row in rows.values()),
        "queried_operands": len(endpoints),
        "operands_bound_by_java_location": len(location_bound),
        "operands_with_candidates": sum(bool(trace["candidates"]) for trace in traces.values()),
        "candidate_paths": sum(len(trace["candidates"]) for trace in traces.values()),
        "operand_statuses": dict(Counter(trace["status"] for trace in traces.values())),
    }
    if endpoints:
        summary["query_sha256"] = sha256((graph / "slice.sc").read_bytes()).hexdigest()
    if inputs is not None:
        covered = sum(any("proposal_id" in path["source"] for operand in row["joern"]["operands"]
                          for path in operand["candidates"]) for row in rows.values())
        summary["source_proposals"] = {"inventory_sha256": digest(inputs), "typed_candidates": len(inputs["candidates"]),
                                       "proposed_sources": len(proposals), "matched_proposed_sources": matched_proposals,
                                       "proposal_paths": sum(len(trace["candidates"]) for trace in proposal_traces.values()),
                                       "warnings_with_proposal_paths": covered}
    save_json(output / "summary.json", summary)
    return summary


def candidate_context(row, paths):
    """Show how CPG candidates compare with the independently derived Java paths."""
    files = {file["path"]: file["file_id"] for file in (row["source"], *row.get("helpers", []))}
    java_paths = [path for path in paths if path["value_origin"] == "http_input_in_value"]
    review = {"status": row["joern"]["status"], "candidate_only": True, "operands": []}
    for operand in row["joern"]["operands"]:
        sources = {}
        for candidate in operand["candidates"]:
            source = candidate["source"]
            ref = (source["path"], source["line"], source["name"])
            source_ref = {"file_id": files.get(ref[0]), "line": ref[1]}
            linked = [path["path_id"] for path in java_paths
                      if path["Sink"]["operand_index"] == operand["operand_index"]
                      and source_ref in path["Source"]
                      and ("argv_index" not in operand or path["Sink"]["argv_index"] == operand["argv_index"])]
            details = {"path": ref[0], "line": ref[1], "api": ref[2], "java_path_ids_same_source_and_operand": linked}
            if "proposal_id" in source:
                details.update(proposal_id=source["proposal_id"], verification_status=candidate.get("verification_status"),
                               java_path_ids_from_proposal=[path["path_id"] for path in java_paths
                                                            if any(item["id"] == source["proposal_id"]
                                                                   for item in path.get("source_proposals", []))
                                                            and path["Sink"]["operand_index"] == operand["operand_index"]
                                                            and ("argv_index" not in operand
                                                                 or path["Sink"]["argv_index"] == operand["argv_index"])])
            sources[ref] = details
        entry = {key: value for key, value in operand.items()
                 if key not in {"candidates", "proposal_status", "proposal_search_limit_hit"}}
        review["operands"].append({**entry, "candidate_sources": list(sources.values())})
    return review
