"""Inventory, classify and independently verify source proposals for process operands."""

import argparse
from collections import defaultdict
from itertools import zip_longest
from pathlib import Path

from common.ollama_review import MODEL, OPTIONS, decode_response, digest, read, read_results, run_requests, serial
from common.run_io import save_json

from ..path_traversal.evidence.path_cpg import project_sites
from ..path_traversal.evidence import path_source_specs
from .command_path_review import verified_child_uses
from .command_review_proof import candidate_path, locations, proof_roles, source_line


SCOPE = "cwe78-command-source-proposals"
MAX_PER_WARNING = 8
VERSION = "command-source-proposals-v1"
SYSTEM = path_source_specs.SYSTEM.replace("Path Traversal", "Command Injection (CWE-78)")
SCHEMA = path_source_specs.SCHEMA
BATCH_SIZE = 4


def inventory(rows, endpoints_by_issue, files, project, jars, output, provenance):
    typed = []
    project_sites(files, project, output, jars, value_facts=True, source_candidates=typed)
    calls_by_file = defaultdict(list)
    for call in typed:
        calls_by_file[call["path"]].append(call)

    candidates, by_alert, by_operand = {}, {}, {}
    for issue, row in rows.items():
        _, operands = endpoints_by_issue[issue]
        by_alert[issue] = []
        by_operand[issue] = []
        if not operands:
            continue
        anchor, = row["java_evidence"]["anchors"]
        values = anchor.get("command_values", [])
        unresolved = [operand["joern_argument_index"] for _, operand in operands if (
            not (relevant := [v for v in values if v["operand_index"] == operand["operand_index"]
                              and ("argv_index" not in operand or v["argv_index"] == operand["argv_index"])])
            or any(v["origin"] == "unresolved" for v in relevant)
        )]
        if not unresolved:
            continue
        by_operand[issue] = unresolved
        start, _ = anchor["scope"]
        possible = [call for call in calls_by_file[row["source"]["path"]] if start <= call["line"] <= anchor["line"]]
        possible.sort(key=lambda call: (-call["line"], call["column"], call["method"]))
        for call in possible:
            if entry := path_source_specs.candidate_record(call, files):
                key, record = entry
                if candidates.setdefault(key, record) != record:
                    raise ValueError("Conflicting verified source proposal ID")
                if key not in by_alert[issue]:
                    by_alert[issue].append(key)
                if len(by_alert[issue]) == MAX_PER_WARNING:
                    break
    return {"scope": SCOPE, "version": VERSION, **provenance,
            "candidates": candidates, "by_alert": by_alert, "unresolved_arguments": by_operand}


def source_key(record):
    return record["path"], record["line"], record["method"]


def label_requests(data):
    candidates = data["candidates"]
    keys = sorted(candidates)
    items = {}
    for offset in range(0, len(keys), BATCH_SIZE):
        ids = keys[offset:offset + BATCH_SIZE]
        batch = {key: candidates[key] for key in ids}
        prompt = [{"id": key, **{name: item[name] for name in ("owner", "method", "parameters", "return_type")},
                   **item["context"]} for key, item in batch.items()]
        row = {"alert": {"candidate_ids": ids}, "source": {"sha256": digest(batch)}, "candidates": batch}
        items[f"source-batch-{offset // BATCH_SIZE + 1:04d}"] = row, {
            "model": MODEL, "options": OPTIONS, "system": SYSTEM, "prompt": serial(prompt), "format": SCHEMA,
            "stream": False,
        }
    return items


def label_config(data):
    return {"version": VERSION, "inventory_sha256": digest(data), "system_sha256": digest(SYSTEM),
            "schema_sha256": digest(SCHEMA)}


def assess_labels(result, row):
    abstentions = []
    result["source_labels"] = path_source_specs.validate_labels(decode_response(result), row["candidates"],
                                                              abstentions=abstentions)
    if abstentions:
        result["source_label_abstentions"] = abstentions


def load_proposals(current, folder, model_digest):
    config = label_config(current)
    labels = {}
    if current["candidates"]:
        manifest, records = read_results(folder)
        items = label_requests(current)
        if (manifest["model_digest"] != model_digest or records.keys() != items.keys()
                or any(manifest.get(key) != val for key, val in config.items())):
            raise ValueError("Nhãn nguồn Qwen không khớp danh mục hoặc model đã khóa")
        for key, (row, request) in items.items():
            _, archived = records[key]
            if not archived or "error" in archived or archived["request"] != request:
                raise ValueError(f"Thiếu phản hồi nguồn hợp lệ cho {key}")
            checked = {"ollama_response": archived["ollama_response"]}
            assess_labels(checked, row)
            if checked["source_labels"] != archived.get("source_labels"):
                raise ValueError(f"Nhãn nguồn đã lưu không khớp phản hồi Qwen cho {key}")
            labels.update(checked["source_labels"])
    elif read(folder / "manifest.json") != {**config, "state": "no_candidates", "model_digest": model_digest}:
        raise ValueError("Danh mục nguồn trống không khớp lượt gán nhãn")

    origins = defaultdict(list)
    for key, candidate in current["candidates"].items():
        origins[source_key(candidate)].append(key)
    return {origin: {**current["candidates"][key], "name": origin[2], "proposal_id": key,
                     "proposal_citation": labels[key]["citation"]}
            for origin, keys in origins.items() if len(keys) == 1
            for key in keys if labels[key]["label"] == "external_read"}


def verify_candidate(row, operand, candidate):
    """Require the proposed call and a grounded returned HTTP origin on one Java value path."""
    source = candidate["source"]
    context = row["review_context"]
    files = {file["path"]: file["file_id"] for file in (row["source"], *row.get("helpers", []))}
    definition = source["definition"]
    definition_id = files.get(definition["path"])
    call = {"file_id": files.get(source["path"]), "line": source["line"]}
    cited = {"file_id": definition_id, "line": source["proposal_citation"]["line"]}
    at_operand = [path for path in context["paths"] if (
        path["Sink"]["line"] == operand["api_line"]
        and path["Sink"]["operand_index"] == operand["operand_index"]
        and ("argv_index" not in operand or path["Sink"]["argv_index"] == operand["argv_index"])
    )]
    matches = [path for path in at_operand if call in path["Steps"] and cited in path["Source"] + path["Steps"]
               and any(ref["file_id"] == definition_id and definition["line"] <= ref["line"] <= definition["end_line"]
                       for ref in path["Source"])]
    if not matches:
        return ("fixed_operand" if at_operand and all(path["value_origin"] == "fixed_text" for path in at_operand)
                else "source_return_or_transfer_unverified"), []
    if operand.get("process_start_line") is None:
        return "process_start_unverified", []
    if context.get("scope") == "process_builder_configuration" and (
            context.get("execution", {}).get("line") != operand["process_start_line"]):
        return "process_start_unverified", []

    cpg_steps = {(node["path"], node["line"]) for node in candidate["nodes"]} - {
        (source["path"], source["line"]), (operand["path"], operand["api_line"]),
        (operand["path"], operand["argument_line"]),
    }
    mapped_steps = {(files.get(path), line) for path, line in cpg_steps}
    if cpg_steps:
        matches = [path for path in matches if any((ref["file_id"], ref["line"]) in mapped_steps
                                                  for ref in path["Steps"])]
        if not matches:
            return "joern_transfer_unverified", []

    verified = []
    for path in matches:
        if not candidate_path(path, "LIKELY_TP"):
            continue
        children = verified_child_uses(path) if path["Sink"]["effect"] == "environment" else [None]
        refs = locations(row)
        if any(all(any(source_line(refs, ref) for ref in group) for group in proof_roles(row, path, child).values())
               for child in children):
            verified.append({**path, "source_proposal": {"id": source["proposal_id"], "call": call,
                                                         "definition_citation": cited}})
    return ("eligible" if verified else "execution_role_or_proof_unverified"), verified


def merge_verified_paths(row, verified_row, paths):
    """Keep the baseline file IDs stable and add only files used by accepted proofs."""
    by_path = {file["path"]: file for file in (row["source"], *row.get("helpers", []))}
    verified_files = {file["file_id"]: file for file in (verified_row["source"], *verified_row.get("helpers", []))}
    promoted = row.setdefault("verified_proposal_paths", [])

    def file_id(key):
        file = verified_files[key]
        existing = by_path.get(file["path"])
        if existing:
            if existing["sha256"] != file["sha256"]:
                raise ValueError("Rechecked evidence differs from the baseline snapshot")
            # The second probe can include more verified lines of the same helper.
            if existing["lines"] != file["lines"]:
                existing["lines"] = [left or right for left, right in zip_longest(existing["lines"], file["lines"], fillvalue="")]
            return existing["file_id"]
        assigned = "F" + str(len(by_path))
        file = {**file, "file_id": assigned}
        by_path[file["path"]] = file
        row.setdefault("helpers", []).append(file)
        return assigned

    def remap(value):
        if isinstance(value, list):
            return [remap(item) for item in value]
        if not isinstance(value, dict):
            return value
        result = {}
        for key, item in value.items():
            if key in ("file_id", "resource_file_id"):
                result[key] = file_id(item)
            elif key == "program_resource_ids":
                result[key] = [file_id(fid) for fid in item]
            else:
                result[key] = remap(item)
        return result

    for proof in paths:
        item = remap({key: value for key, value in proof.items() if key != "path_id"})
        if item not in promoted:
            promoted.append(item)


def attach_verified_paths(row, context):
    paths = context["paths"]
    for promoted in row.get("verified_proposal_paths", []):
        proof = {key: value for key, value in promoted.items() if key != "source_proposal"}
        same = next((path for path in paths if {
            key: value for key, value in path.items() if key not in {"path_id", "source_proposals"}
        } == proof), None)
        if same is None:
            same = {**proof, "path_id": f"P{len(paths) + 1}"}
            paths.append(same)
        provenance = same.setdefault("source_proposals", [])
        if promoted["source_proposal"] not in provenance:
            provenance.append(promoted["source_proposal"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--model-digest", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    data = read(args.inventory)
    if (data.get("scope") != SCOPE or data.get("version") != VERSION or args.timeout <= 0
            or data.get("model_digest") != args.model_digest):
        parser.error("Cần danh mục nguồn CWE-78, digest model đã khóa và timeout dương")
    if data["candidates"]:
        run_requests(label_requests(data), args.out, args.timeout, label_config(data), SYSTEM, SCHEMA,
                     assess_labels, dry_run=args.dry_run, expected_model_digest=args.model_digest,
                     stop_on_connection_error=True)
    else:
        args.out.mkdir()
        save_json(args.out / "manifest.json", {**label_config(data), "state": "no_candidates",
                                             "model_digest": args.model_digest})
        print("Không có lời gọi đủ điều kiện đề xuất nguồn CWE-78.")


if __name__ == "__main__":
    main()
