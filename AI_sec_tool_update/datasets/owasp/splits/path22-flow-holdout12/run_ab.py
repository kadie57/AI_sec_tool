"""Compare two Path Traversal evidence layouts on one frozen SonarQube run."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from analyzers.path_traversal.evidence.path_citation_audit import BRANCH_ROLES, check_citations, location
from analyzers.path_traversal.path_llm_experiment import (
    PATH_SCHEMA, PROMPT_PROFILES, assess_response, load_saved_reviews, plan, reusable_reviews, score,
    scoring_inputs, verify_saved_assessment,
)
from analyzers.path_traversal.path_project_flow_experiment import export_project_flows
from analyzers.path_traversal.path_source_spec_experiment import label_sources, load_labels
from analyzers.path_traversal.run_owasp_path_holdout import BENCHMARK
from common.ollama_review import read, run_requests, write


def source_inventory(run, dataset, frozen):
    output = run / "source-B/inventory"
    inventory = output / "source-inventory.json"
    if not inventory.is_file():
        export_project_flows(
            run / "base-evidence/path_evidence.jsonl", run / "collection", dataset / "sources", output,
            frozen["joern_image_id"], BENCHMARK, value_facts=True, inventory_only=True, include_library=True,
        )
    return read(inventory)


def prepare_source_b(run, dataset, frozen, timeout):
    evidence = run / "source-B/evidence"
    if (evidence / "manifest.json").exists():
        return
    inventory = source_inventory(run, dataset, frozen)
    labels = {}
    if inventory["candidates"]:
        label_dir = run / "source-B/labels"
        digest = frozen["review"]["model_digest"]
        labels = (load_labels(inventory, label_dir, digest) if label_dir.exists()
                  else label_sources(inventory, label_dir, digest, timeout))
    export_project_flows(
        run / "base-evidence/path_evidence.jsonl", run / "collection", dataset / "sources", evidence,
        frozen["joern_image_id"], BENCHMARK, value_facts=True, source_experiment=(inventory, labels),
        comparison_baseline=run / "evidence", include_library=True,
    )


def raw_review(row, result, payload):
    if "error" in result:
        return {"error": result["error"], "audit": "REVIEW_ERROR"}
    response = verify_saved_assessment(result, row)
    citations = {location(ref) for ref in response["citations"]}
    checks = []
    for operand in payload.get("file_operand_evidence", []):
        value = operand["java_value"]
        if not (value.get("helper_value_transfer") or value.get("request_header_name_route")):
            continue
        checks.append({
            "operation": operand["api"],
            "file_operation_cited": location(operand["api"]) in citations,
            "branch_lines": [
                {**step, "cited": location(step) in citations}
                for step in value["supporting_steps"]
                if step["role"].removeprefix("helper_") in BRANCH_ROLES
                or step["role"] in {"header_name_loop_guard", "header_name_values_guard",
                                    "header_name_selected_assignment"}
            ],
        })
    return {**response, "audit": check_citations(payload, response)["status"], "route_checks": checks}


def compare(row_pairs, reference, a_score, b_score):
    cases = []
    for issue, (row, request_b, record_a, record_b, changed) in row_pairs.items():
        sample = Path(row["source"]["path"]).stem
        expected = "LIKELY_TP" if reference[sample] else "LIKELY_FP"
        payload = json.loads(request_b["prompt"])
        cases.append({
            "issue_id": issue, "sample": sample, "expected": expected, "request_changed": changed,
            "A": raw_review(row, record_a, payload), "B": raw_review(row, record_b, payload),
        })
    groups = {"all": cases, "changed_requests": [case for case in cases if case["request_changed"]]}
    return {
        "citation_scope": "Qwen's original citations, checked against the same prepared evidence for both arms.",
        "sonarqube": a_score["sonarqube"], "qwen_A": a_score["qwen"], "qwen_B": b_score["qwen"],
        "coverage": {group: {
            "warnings": len(rows),
            **{arm: {
                "correct": sum(case[arm].get("verdict") == case["expected"] for case in rows),
                "audit": dict(Counter(case[arm]["audit"] for case in rows)),
            } for arm in ("A", "B")},
        } for group, rows in groups.items()},
        "cases": cases,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="Thư mục được tạo bởi run_owasp_path_holdout --prepare-only.")
    parser.add_argument("stage", choices=("source-B", "preview", "A", "B"),
                        help="source-B chuẩn bị bằng chứng chung. A và B chỉ đổi cách đóng gói.")
    parser.add_argument("--timeout", type=int, default=1800)
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout phải lớn hơn 0")

    dataset = Path(__file__).resolve().parent
    frozen = read(dataset / "plan.json")
    if read(args.run / "plan.json") != frozen:
        raise ValueError("Lượt chuẩn bị phải thuộc đúng tập OWASP đã chốt.")
    if args.stage == "source-B":
        prepare_source_b(args.run, dataset, frozen, args.timeout)
    evidence = args.run / "source-B/evidence/path_evidence.jsonl"
    evidence_manifest = evidence.with_name("manifest.json")
    if not evidence_manifest.is_file():
        raise ValueError("Chạy bước source-B để chuẩn bị bằng chứng chung trước.")
    source_evidence = read(evidence_manifest)
    prior_evidence = args.run / "evidence/path_evidence.jsonl"
    if (source_evidence["state"] != "COMPLETED" or not source_evidence.get("source_experiment")
            or source_evidence.get("baseline_project_evidence_sha256") != sha256(prior_evidence.read_bytes()).hexdigest()):
        raise ValueError(f"Bằng chứng source-B thiếu hoặc không khớp lượt chuẩn bị: {evidence_manifest}")
    collection = args.run / "collection"
    reference = dataset / "reference_labels.json"
    if sha256(reference.read_bytes()).hexdigest() != frozen["reference_labels_sha256"]:
        raise ValueError("Nhãn tham chiếu khác tập đã chốt.")
    review = frozen["review"]
    profile = review["prompt_profile"]
    config_a, items_a = plan(evidence, profile, evidence_layout=frozen["packaging_ab"]["A"])
    config_b, items_b = plan(evidence, profile, evidence_layout=frozen["packaging_ab"]["B"])
    if items_a.keys() != items_b.keys() or any(config_a[key] != config_b[key] for key in config_a if key != "evidence_layout"):
        raise ValueError("Hai cấu hình phải dùng chung cảnh báo, bằng chứng, model và prompt.")
    _, labels, reference_hash = scoring_inputs(evidence, collection, reference, config_a["analysis_id"])
    changed = {issue for issue in items_a if items_a[issue][1] != items_b[issue][1]}
    groups = {"warnings": items_a.keys(), "changed_requests": changed}
    preview = {}
    for group, issues in groups.items():
        positive = sum(labels[Path(items_a[issue][0]["source"]["path"]).stem] for issue in issues)
        preview[group] = {"total": len(issues), "positive": positive, "negative": len(issues) - positive}
    print(json.dumps(preview, ensure_ascii=False), flush=True)
    if args.stage in ("source-B", "preview"):
        return

    output = args.run / args.stage
    if args.stage == "A":
        config, items, reused = config_a, items_a, {}
    else:
        a_results = args.run / "A/llm"
        a_manifest, saved_config, _, a_records = load_saved_reviews(evidence, a_results)
        if (a_manifest["model_digest"] != review["model_digest"]
                or saved_config != config_a or a_manifest.get("reference_sha256") != reference_hash):
            raise ValueError("Đối chứng A dùng cấu hình khác bản đã chốt.")
        a_score = score(evidence, a_results, collection, reference)
        config, items = config_b, items_b
        reused = reusable_reviews(a_results, config, items, review["model_digest"])
        valid_a = {issue for issue, (_, result) in a_records.items() if result and "error" not in result}
        if reused.keys() != (items.keys() - changed) & valid_a:
            raise ValueError("Chỉ được dùng lại phản hồi A khi toàn bộ yêu cầu trùng khớp.")
    output.mkdir(exist_ok=False)
    config.update(reference_sha256=reference_hash, reused_response_count=len(reused))
    print(f"Gửi Qwen {len(items) - len(reused)} cảnh báo. Dùng lại {len(reused)} phản hồi.", flush=True)
    run_requests(items, output / "llm", args.timeout, config, PROMPT_PROFILES[profile], PATH_SCHEMA, assess_response,
                 expected_model_digest=review["model_digest"], reused_results=reused)
    summary = score(evidence, output / "llm", collection, reference)
    write(output / "summary.json", summary)
    print(json.dumps(summary["qwen"], ensure_ascii=False), flush=True)
    if args.stage == "B":
        _, _, _, b_records = load_saved_reviews(evidence, output / "llm")
        pairs = {issue: (row, request, a_records[issue][1], b_records[issue][1], issue in changed)
                 for issue, (row, request) in items_b.items()}
        report = compare(pairs, labels, a_score, summary)
        report.update(evidence_sha256=config_b["evidence_sha256"], source_experiment=source_evidence["source_experiment"])
        write(args.run / "comparison.json", report)
        print(json.dumps(report["coverage"], ensure_ascii=False), flush=True)
        print(args.run / "comparison.json")


if __name__ == "__main__":
    main()
