"""Replay a claim-by-claim Path Traversal review against frozen Qwen responses."""

import argparse
import json
from pathlib import Path

from common.ollama_review import digest, read

from .evidence.path_citation_audit import EXTERNAL_ORIGINS, FIXED_ORIGINS, location, reference
from .evidence.path_citation_selection import numbered_code
from .evidence.path_cpg import same_method_operand_lines
from .evidence.path_java_explanations import verified_factory_support
from .path_llm_experiment import load_saved_reviews, scoring_inputs, verify_saved_assessment


def verified_coordinates(row, payload, review, code):
    """Use the typed file operand and, where needed, one selected Joern route."""
    targets = [operation for operation in payload["project_flow"]["operations"]
               if operation["target"]["api_line"] == review["operation_line"]]
    if len(targets) != 1 or payload["project_flow"]["unverified_operand_count"]:
        return set(), False
    operation, = targets
    target = operation["target"]
    value = target.get("java_operand_value", {})
    verified = value.get("origin") in FIXED_ORIGINS | EXTERNAL_ORIGINS
    allowed = {location(step) for step in value.get("steps", [])}
    allowed.update(("F0", n) for n in same_method_operand_lines(row, target))
    allowed.add((target["file_id"], target["api_line"]))
    if origin := review.get("joern_source"):
        matches = [path for path in operation["paths"] if location(path["source"]) == tuple(origin)]
        verified = len(matches) == 1 and value.get("origin") in EXTERNAL_ORIGINS
        if verified:
            path, = matches
            allowed.add(location(path["source"]))
            allowed.update(location(step) for step in path["steps"])
            if context := path.get("java_source_context"):
                allowed.update((context["file_id"], n) for n in range(context["line"], context["end_line"] + 1))
    if value.get("resolved_dispatch"):
        for item in payload.get("file_operand_evidence", []):
            if location(item["api"]) == (target["file_id"], target["api_line"]):
                allowed.update(location(ref) for _, ref in verified_factory_support(item, code))
    return allowed & code.keys(), verified


def audit(evidence, results, collection, labels_file, review_file):
    manifest, config, items, records = load_saved_reviews(evidence, results)
    enforce_evidence = config.get("evidence_failure_policy") == "unknown"
    _, labels, label_hash = scoring_inputs(evidence, collection, labels_file, config["analysis_id"])
    if manifest.get("reference_sha256") != label_hash:
        raise ValueError("Nhãn tham chiếu khác lượt Qwen đã lưu.")
    reviews = read(review_file)
    if reviews["evidence_sha256"] != config["evidence_sha256"] or reviews["cases"].keys() != items.keys():
        raise ValueError("Biên bản rà soát phải khớp toàn bộ gói cảnh báo đã lưu.")
    cases = []
    for issue, (row, request) in items.items():
        archived, result = records[issue]
        response = verify_saved_assessment(result, row, enforce_evidence=enforce_evidence)
        review = reviews["cases"][issue]
        if (review["request_sha256"] != archived["request_sha256"]
                or review["response_sha256"] != digest(response)):
            raise ValueError(f"Phản hồi đã thay đổi từ lần rà soát: {issue}")
        sample = Path(row["source"]["path"]).stem
        payload = json.loads(request["prompt"])
        code = numbered_code(payload)
        expected = "LIKELY_TP" if labels[sample] else "LIKELY_FP"
        verdict = response["verdict"]
        original = {location(ref) for ref in response["citations"]}
        needed = {(file_id, line) for file_id, line in review["required"]}
        allowed, verified = verified_coordinates(row, payload, review, code)
        if review["finding"] not in {"supported", "explanation_conflict", "evidence_gap"}:
            raise ValueError(f"Trạng thái rà soát không được hỗ trợ: {issue}")
        supported = review["finding"] == "supported" and verified and bool(needed) and needed <= allowed
        added = sorted(needed - original) if supported else []
        cases.append({
            "sample": sample, "issue_id": issue, "expected": expected, "verdict": verdict,
            "verdict_outcome": "unknown" if verdict == "UNKNOWN" else "correct" if verdict == expected else "wrong",
            "explanation": response["explanation"], "finding": review["finding"], "missing_link": review["missing_link"],
            "evidence_availability": review["evidence_availability"],
            "original_citations": response["citations"],
            "missing_from_qwen_citations": [reference(coord) for coord in sorted(needed - original)],
            "missing_from_verified_route": [reference(coord) for coord in sorted(needed - allowed)],
            "added": [{**reference(coord), "code": code[coord]} for coord in added],
            "sufficient_before": supported and needed <= original,
            "sufficient_after": supported,
        })
    summary = {name: sum(case["verdict_outcome"] == name for case in cases) for name in ("correct", "wrong", "unknown")}
    return {
        "warnings": len(cases), "evidence_sha256": config["evidence_sha256"], "reference_sha256": label_hash,
        "metric": "Archived Qwen explanation, exact file operand and manually reviewed claim support; UNKNOWN stays separate.",
        **{stage: {**summary, "correct_and_sufficient": sum(
            case["verdict_outcome"] == "correct" and case[f"sufficient_{stage}"] for case in cases
        )} for stage in ("before", "after")},
        "cases": cases,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--review", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    report = audit(args.run / "source-B/evidence/path_evidence.jsonl", args.run / "A/llm", args.run / "collection",
                   args.reference, args.review)
    with args.out.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    print(json.dumps({key: report[key] for key in ("warnings", "before", "after")}, ensure_ascii=False))
    print(args.out)


if __name__ == "__main__":
    main()
