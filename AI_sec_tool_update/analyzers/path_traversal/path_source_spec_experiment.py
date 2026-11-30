"""Evaluate Qwen source proposals on a fixed set of Path Traversal warnings."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import subprocess

import requests

from common.ollama_review import (
    MODEL, OPTIONS, decode_response, digest, read, read_results, run_requests, serial, write,
)

from .evidence import path_source_specs as specs
from .path_llm_experiment import (
    PATH_SCHEMA, PROMPT_PROFILES, assess_response, load_saved_reviews, plan, reusable_reviews, score, scoring_inputs,
)
from .path_project_flow_experiment import VALUE_PROJECT_VERSION, export_project_flows

BATCH_SIZE = 4


def batches(inventory):
    if inventory["version"] not in specs.PROFILES:
        raise ValueError("Unsupported Path Traversal source inventory.")
    system, schema = specs.PROFILES[inventory["version"]]
    candidates = inventory["candidates"]
    keys = sorted(candidates)
    items = {}
    for offset in range(0, len(keys), BATCH_SIZE):
        ids = keys[offset:offset + BATCH_SIZE]
        batch = {key: candidates[key] for key in ids}
        payload = [
            {"id": key, "owner": item["owner"], "method": item["method"], "parameters": item["parameters"],
             "return_type": item["return_type"], **item["context"],
             **({"call_line": item["line"], "library": item["library"]} if "library" in item else {})}
            for key, item in batch.items()
        ]
        row = {"alert": {"candidate_ids": ids}, "source": {"sha256": digest(batch)}, "candidates": batch}
        request = {"model": MODEL, "options": OPTIONS, "system": system, "format": schema,
                   "prompt": serial(payload), "stream": False}
        items[f"source-batch-{offset // BATCH_SIZE + 1:04d}"] = row, request
    return items


def assess_batch(result, row):
    abstentions = []
    result["source_labels"] = specs.validate_labels(decode_response(result), row["candidates"],
                                                   abstentions=abstentions)
    if abstentions:
        result["source_label_abstentions"] = abstentions


def label_config(inventory):
    version = inventory["version"]
    system, schema = specs.PROFILES[version]
    return {"version": version, "inventory_sha256": digest(inventory),
            "system_sha256": digest(system), "schema_sha256": digest(schema)}


def label_sources(inventory, output, model_digest, timeout, *, dry_run=False):
    items = batches(inventory)
    if not items:
        raise ValueError("No typed source candidates in this inventory.")
    system, schema = specs.PROFILES[inventory["version"]]
    run_requests(items, output, timeout, label_config(inventory), system, schema,
                 assess_batch, dry_run=dry_run, expected_model_digest=model_digest, stop_on_connection_error=True)
    if not dry_run:
        return load_labels(inventory, output, model_digest)
    return {}


def load_labels(inventory, folder, model_digest, *, audit=None):
    manifest, records = read_results(folder)
    items = batches(inventory)
    if (manifest["model_digest"] != model_digest or records.keys() != items.keys()
            or any(manifest.get(key) != value for key, value in label_config(inventory).items())):
        raise ValueError("Saved labels do not match the inventory, schema or Qwen version.")
    labels = {}
    for key, (row, request) in items.items():
        archived, result = records[key]
        if not result or archived["request_sha256"] != digest(request):
            raise ValueError(f"No valid saved Qwen response for {key}.")
        error = result.get("error")
        recoverable = isinstance(error, str) and error.startswith("Source label cites unsupported context: ")
        if error is not None and (not recoverable or "source_labels" in result or "ollama_response" not in result):
            raise ValueError(f"No valid saved Qwen response for {key}: {error}")
        assessed = {"ollama_response": result["ollama_response"]}
        assess_batch(assessed, row)
        if not recoverable and (assessed["source_labels"] != result.get("source_labels")
                                or assessed.get("source_label_abstentions") != result.get("source_label_abstentions")):
            raise ValueError(f"Saved labels differ from the original response for {key}.")
        if audit is not None:
            if recoverable:
                audit["recovered_batches"].append(key)
            audit["abstentions"].extend(assessed.get("source_label_abstentions", []))
        labels.update(assessed["source_labels"])
    return labels


def frozen_run(run):
    path = run / "evidence/path_evidence.jsonl"
    evidence = read(path.with_name("manifest.json"))
    reviews, _, _, _ = load_saved_reviews(path, run / "llm")
    base = run / "base-evidence/path_evidence.jsonl"
    if (evidence["version"] != VALUE_PROJECT_VERSION
            or sha256(base.read_bytes()).hexdigest() != evidence["baseline_evidence_sha256"]):
        raise ValueError("Use a completed Path Traversal run with the matching base evidence.")
    return base, evidence, reviews


def compare_verdicts(run, augmented, reference, output, reviews, timeout):
    evidence = augmented / "path_evidence.jsonl"
    manifest = read(augmented / "manifest.json")
    comparison = read(augmented / "source-comparison.json")
    expected = {case["issue_id"] for case in comparison["cases"] if case["added_proposal_paths"]}
    profile = reviews["prompt_profile"]
    config, items = plan(evidence, profile, evidence_layout=reviews["evidence_layout"])
    saved = run / "llm"
    reusable = reusable_reviews(saved, config, items, reviews["model_digest"])
    if (manifest["source_experiment"]["inventory_sha256"] != comparison["inventory_sha256"]
            or manifest.get("baseline_project_evidence_sha256") != reviews["evidence_sha256"]
            or items.keys() != {case["issue_id"] for case in reviews["cases"]}
            or items.keys() - reusable.keys() != expected):
        raise ValueError("Requests changed outside the source-proposal comparison. Freeze a paired baseline first.")
    collection = run / "collection"
    _, _, label_hash = scoring_inputs(evidence, collection, reference, config["analysis_id"])
    before = score(run / "evidence/path_evidence.jsonl", saved, collection, reference)
    if read(run / "summary.json")["reference_sha256"] != label_hash:
        raise ValueError("The comparison must use the same reference labels as the baseline.")
    print(f"Reusable warning responses: {len(reusable)}/{len(items)}; new calls: {len(expected)}.", flush=True)
    if expected:
        config.update(reuse_source=str(saved), reused_response_count=len(reusable), reference_sha256=label_hash)
        run_requests(items, output / "llm", timeout, config, PROMPT_PROFILES[profile], PATH_SCHEMA, assess_response,
                     expected_model_digest=reviews["model_digest"], reused_results=reusable,
                     stop_on_connection_error=True)
        after = score(evidence, output / "llm", collection, reference)
        write(output / "summary.json", after)
    else:
        output.mkdir(parents=True, exist_ok=False)
        after = before
    former = {case["issue_id"]: case for case in before["cases"]}
    changes = [{"sample": case["sample"], "issue_id": case["issue_id"],
                "before": former[case["issue_id"]]["verdict"], "after": case["verdict"],
                "reference_vulnerability": case["reference_vulnerability"],
                "before_outcome": former[case["issue_id"]]["outcome"], "after_outcome": case["outcome"],
                "matches_reference": case["outcome"] in {"TP", "TN"}}
               for case in after["cases"] if case["verdict"] != former[case["issue_id"]]["verdict"]]
    result = {
        "source_review": str(saved), "source_experiment": str(augmented), "new_model_calls": len(expected),
        "before": before["qwen"], "after": after["qwen"],
        "verdicts_changed": len(changes), "verdict_changes": changes,
        "reviewed": [{"sample": case["sample"], "issue_id": case["issue_id"],
                      "before": former[case["issue_id"]]["outcome"], "after": case["outcome"]}
                     for case in after["cases"] if case["issue_id"] in expected],
    }
    write(output / "verdict-comparison.json", result)
    print(json.dumps({key: result[key] for key in ("new_model_calls", "before", "after")}, ensure_ascii=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    inventory = sub.add_parser("inventory", help="Liệt kê các lời gọi Java có thể cung cấp giá trị đường dẫn.")
    label = sub.add_parser("label", help="Dùng Qwen phân loại nguồn của các lời gọi.")
    apply = sub.add_parser("apply", help="So sánh nguồn hiện tại và nguồn bổ sung trên cùng CPG và đích.")
    judge = sub.add_parser("judge", help="Thẩm định lại cảnh báo có đường đi bổ sung và chấm kết quả A/B.")
    for command in (inventory, label, apply, judge):
        command.add_argument("--run", type=Path, required=True)
        command.add_argument("--out", type=Path, required=True)
    for command in (inventory, apply):
        command.add_argument("--source-root", type=Path, required=True)
        command.add_argument("--benchmark-root", type=Path, default=Path.home() / "AI_sec_benchmarks/BenchmarkJava")
    for command in (label, apply):
        command.add_argument("--inventory", type=Path, required=True)
    label.add_argument("--dry-run", action="store_true")
    inventory.add_argument("--include-library", action="store_true",
                           help="Xét thêm lời gọi JDK đọc chuỗi, kể cả API không có thân hàm trong dự án.")
    label.add_argument("--timeout", type=int, default=1800)
    apply.add_argument("--labels", type=Path, required=True, help="Thư mục phản hồi do lệnh label tạo.")
    judge.add_argument("--augmented", type=Path, required=True)
    judge.add_argument("--reference", type=Path, required=True)
    judge.add_argument("--timeout", type=int, default=1800)
    args = parser.parse_args()

    base, evidence, reviews = frozen_run(args.run)
    if args.action == "judge":
        if args.timeout <= 0:
            parser.error("--timeout phải lớn hơn 0")
        compare_verdicts(args.run, args.augmented, args.reference, args.out, reviews, args.timeout)
        return
    if args.action in {"label", "apply"}:
        typed = read(args.inventory)
        if (typed["analysis_id"] != evidence["analysis_id"]
                or typed["baseline_evidence_sha256"] != evidence["baseline_evidence_sha256"]):
            raise ValueError("The source inventory belongs to a different warning collection.")
    if args.action == "label":
        if args.timeout <= 0:
            parser.error("--timeout phải lớn hơn 0")
        predicted = label_sources(typed, args.out, reviews["model_digest"], args.timeout, dry_run=args.dry_run)
        print(f"Candidates: {len(typed['candidates'])}. Validated labels: {len(predicted)}.")
        return

    experimental = None
    if args.action == "apply":
        audit = {"recovered_batches": [], "abstentions": []}
        experimental = typed, load_labels(typed, args.labels, reviews["model_digest"], audit=audit)
    count = export_project_flows(base, args.run / "collection", args.source_root, args.out,
                                 evidence["joern_image_id"], args.benchmark_root, value_facts=True,
                                 inventory_only=args.action == "inventory", source_experiment=experimental,
                                 comparison_baseline=args.run / "evidence" if experimental is not None else None,
                                 include_library=(args.include_library if args.action == "inventory"
                                                  else typed["version"] == specs.LIBRARY_VERSION))
    if args.action == "inventory":
        print(f"{count} typed candidates. {args.out / 'source-inventory.json'}")
        return
    audit["effective_label_counts"] = dict(Counter(label["label"] for label in experimental[1].values()))
    write(args.out / "source-label-assessment.json", audit)
    config, items = plan(args.out / "path_evidence.jsonl", reviews["prompt_profile"],
                         evidence_layout=reviews["evidence_layout"])
    reusable = reusable_reviews(args.run / "llm", config, items, reviews["model_digest"])
    print(f"Reusable reviews: {len(reusable)}/{len(items)}. {args.out / 'source-comparison.json'}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError, RuntimeError, requests.RequestException, subprocess.SubprocessError) as error:
        raise SystemExit(str(error)) from None
