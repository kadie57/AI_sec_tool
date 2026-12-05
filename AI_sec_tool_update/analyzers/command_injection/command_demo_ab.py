"""Run Java + Joern or compare it with Java-only using the integrated Command planner."""

import argparse
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

from common.joern_project import java_dependencies
from common.ollama_review import digest, read, read_results, run_requests
from common.run_io import save_json

from .command_joern_cards import JOERN_CARD_KIND
from .command_replay import classification_outcome
from .command_review_proof import diagnose_unknown
from .run_command_review import check_saved_assessment, load_collection, load_labels
from demo_cli import COMMAND_BASELINE_PROFILE, COMMAND_REVIEW_PROFILES, DEFAULT_IMAGE, command_plan


def plan_arm(args, manifest, collection, libraries, root, *, joern):
    root.mkdir(exist_ok=True)
    options = SimpleNamespace(benchmark_root=args.benchmark_root, benchmark_commit=manifest.get("benchmark_commit"),
                              command_joern=joern, joern_image=args.joern_image)
    config, items, system, schema, assess, deferred = command_plan(
        options, collection, args.source_root, root, libraries, (), profile=args.prompt_profile,
        refine_callers=args.arm == "B",
    )
    plan = read(root / "review-plan.json")["cases"]
    if len(plan) != len(items) + len(deferred):
        raise ValueError("Kế hoạch thẩm định không khớp danh sách ca đã chọn")
    return config, items, system, schema, assess, plan


def comparable(a, b):
    config_a, items_a, system_a, _, assess_a, plan_a = a
    config_b, items_b, system_b, _, assess_b, plan_b = b
    fixed = ("model", "options", "prompt_sha256", "schema_sha256", "version", "evidence_version",
             "request_profile", "analysis_id", "java_evidence_sha256", "evidence_failure_policy")
    row_keys = ("issue_id", "selected", "reason", "path_ids", "evidence_gaps")
    if (any(config_a[key] != config_b[key] for key in fixed) or items_a.keys() != items_b.keys()
            or system_a != system_b or assess_a is not assess_b
            or [[case.get(key) for key in row_keys] for case in plan_a]
            != [[case.get(key) for key in row_keys] for case in plan_b]):
        raise ValueError("Hai cấu hình khác nhau ngoài gói Joern hoặc không cùng chính sách chọn ca")
    for issue, (row, request) in items_a.items():
        augmented, new_request = items_b[issue]
        java_cards = {key: card for key, card in augmented["evidence_cards"].items()
                      if card.get("kind") != JOERN_CARD_KIND}
        if (java_cards != row["evidence_cards"]
                or any(request[key] != new_request[key] for key in ("model", "system", "options"))):
            raise ValueError(f"Bằng chứng Java hoặc cấu hình Qwen đã thay đổi cho {issue}")


def arm_summary(arm, results, labels, *, dry_run, reused=()):
    config, items, _, _, _, plan = arm
    cases = []
    for entry in plan:
        issue = entry["issue_id"]
        result = results.get(issue)
        prepared = bool(entry.get("joern_evidence_ids"))
        case = {**entry, "joern_in_prepared_request": prepared,
                "joern_request_attempted": prepared and bool(result and issue not in reused),
                "joern_response_received": prepared and bool(result and "ollama_response" in result)}
        if not dry_run:
            complete = False
            if not entry["selected"]:
                verdict = "UNKNOWN"
                case["unknown_diagnosis"] = {"status": "missing_evidence", "reason": entry["reason"],
                                             "gaps": entry.get("evidence_gaps", []),
                                             "explanation": " ".join(entry.get("gap_details", [])) or entry["reason"]}
            elif result is None or "error" in result:
                verdict = "ERROR"
                case["error"] = result["error"] if result else "Thiếu phản hồi Qwen"
            else:
                checked = check_saved_assessment(
                    result, items[issue][0], enforce_evidence=config.get("evidence_failure_policy") == "unknown",
                )
                verdict = checked["assessment"]["verdict"]
                complete = verdict in {"LIKELY_TP", "LIKELY_FP"} and checked.get("citation_audit", {}).get("complete", False)
                case["model_verdict"] = checked.get("model_verdict")
                case["review_reason"] = checked.get("evidence_validation", {}).get("reason")
                case["joern_selected_ids"] = [key for key in checked.get("evidence_selection", {}).get("evidence_ids", [])
                                               if key in entry.get("joern_evidence_ids", [])]
                selected_paths = set(checked.get("evidence_selection", {}).get("path_ids", []))
                cards = items[issue][0].get("evidence_cards", {})
                case["joern_corroborating_ids"] = [key for key in case["joern_selected_ids"]
                                                 if selected_paths.intersection(
                                                     cards[key].get("java_path_ids_same_source_and_operand", []))]
                if diagnosis := diagnose_unknown(items[issue][0], checked):
                    case["unknown_diagnosis"] = diagnosis
            case.update(verdict=verdict, complete_citations=complete)
            if labels:
                truth = labels[entry["sample"]]
                case.update(reference_vulnerability=truth, outcome=classification_outcome(verdict, truth))
        cases.append(case)
    summary = {"warnings": len(cases), "planned_qwen_reviews": len(items),
               "deferred": len(cases) - len(items), "reused_qwen_responses": len(reused),
               "warnings_with_joern_paths": sum(case["joern_status"] == "candidate_paths" for case in cases),
               "warnings_with_joern_in_prepared_request": sum(case["joern_in_prepared_request"] for case in cases),
               "warnings_with_joern_requests_attempted": sum(case["joern_request_attempted"] for case in cases),
               "warnings_with_joern_responses": sum(case["joern_response_received"] for case in cases),
               "joern_statuses": dict(Counter(case["joern_status"] for case in cases)), "cases": cases}
    if not dry_run:
        verdicts = Counter(case["verdict"] for case in cases)
        summary.update(verdicts=dict(verdicts), unknown=verdicts["UNKNOWN"], errors=verdicts["ERROR"],
                       warnings_selecting_joern=sum(bool(case.get("joern_selected_ids")) for case in cases),
                       warnings_selecting_linked_joern=sum(bool(case.get("joern_corroborating_ids")) for case in cases),
                       unsupported_model_tp=sum(case.get("review_reason") == "positive_without_confirmed_input_path"
                                                for case in cases),
                       unknown_diagnoses=dict(Counter(case["unknown_diagnosis"]["status"] for case in cases
                                                       if "unknown_diagnosis" in case)))
        if labels:
            outcomes = Counter(case["outcome"] for case in cases)
            summary.update(correct=outcomes["TP"] + outcomes["TN"], wrong=outcomes["FP"] + outcomes["FN"],
                           correct_with_complete_citations=sum(
                               case["outcome"] in {"TP", "TN"} and case["complete_citations"] for case in cases))
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-run", type=Path, required=True, help="Thư mục collection đã thu thập từ SonarQube.")
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--classpath-plan", type=Path, required=True,
                        help="Kế hoạch classpath hoặc report.json của lượt quét gốc.")
    parser.add_argument("--benchmark-root", type=Path)
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--model-manifest", type=Path, help="Khóa digest model theo hồ sơ Qwen đã lưu.")
    parser.add_argument("--joern-image", default=DEFAULT_IMAGE)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--arm", choices=("AB", "B"), default="AB",
                        help="AB chạy đối chứng. B chạy riêng Java + Joern và ghi trực tiếp vào --out/llm.")
    parser.add_argument("--prompt-profile", choices=COMMAND_REVIEW_PROFILES, default=COMMAND_BASELINE_PROFILE,
                        help="Chọn cùng cấu hình prompt Command cho các lượt trong lần chạy này.")
    parser.add_argument("--sample", action="append", default=[], help="Chỉ chọn mẫu này. Có thể truyền nhiều lần.")
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    args.source_root, args.out = args.source_root.resolve(), args.out.resolve()
    source_collection = args.from_run.resolve()
    protected = [source_collection, args.source_root]
    if args.benchmark_root:
        protected.append(args.benchmark_root.resolve())
    if args.timeout <= 0 or any(args.out.is_relative_to(path) for path in protected):
        parser.error("Cần timeout dương và thư mục đầu ra nằm ngoài dữ liệu đầu vào")

    scan, rows, _ = load_collection(source_collection, args.source_root)
    samples = {key: Path(row["source"]["path"]).stem for key, row in rows.items()}
    if set(args.sample) - set(samples.values()):
        parser.error("Mẫu yêu cầu không có trong cảnh báo CWE-78 đã thu thập")
    wanted = {key for key, sample in samples.items() if not args.sample or sample in args.sample}
    labels, reference_hash = load_labels(args.reference, scan, rows) if args.reference else ({}, None)
    classpath = read(args.classpath_plan)
    libraries = classpath["support_classpath"] if "support_classpath" in classpath else classpath["java_classpath"]
    if java_dependencies([Path(dependency["path"]) for dependency in libraries]) != libraries:
        raise ValueError("Classpath khác bản đã khóa")
    pinned_model = read(args.model_manifest)["model_digest"] if args.model_manifest else None
    args.out.mkdir()
    collection = args.out / "collection"
    save_json(collection / "manifest.json", {**scan, "issue_count": len(wanted)})
    save_json(collection / "issues.json", {"issues": [issue for issue in read(source_collection / "issues.json")["issues"]
                                                      if issue["key"] in wanted]})
    roots = {name: args.out / name for name in ("A", "B")} if args.arm == "AB" else {"B": args.out}
    arms = {name: plan_arm(args, scan, collection, libraries, root, joern=name == "B")
            for name, root in roots.items()}
    if args.arm == "AB":
        comparable(arms["A"], arms["B"])

    previous, reports = {}, {}
    model_digest = pinned_model
    for name, arm in arms.items():
        config, items, system, schema, assess, _ = arm
        reusable = {issue: result for issue, result in previous.items()
                    if issue in items and "error" not in result and digest(items[issue][1]) == digest(result["request"])}
        results = {}
        if items:
            folder = roots[name] / ("dry-run" if args.dry_run else "llm")
            run_requests(items, folder, args.timeout, config, system, schema, assess, dry_run=args.dry_run,
                         expected_model_digest=model_digest, reused_results=reusable)
            if not args.dry_run:
                manifest, records = read_results(folder)
                model_digest = manifest["model_digest"]
                results = {key: result for key, (_, result) in records.items() if result}
        if name == "A":
            previous = results
        reports[name] = arm_summary(arm, results, labels, dry_run=args.dry_run, reused=reusable)

    config = next(iter(arms.values()))[0]
    metadata = {"mode": "dry-run" if args.dry_run else "ollama", "analysis_id": scan["analysis_id"],
                "prompt_sha256": config["prompt_sha256"], "model": config["model"], "model_digest": model_digest,
                "options": config["options"], "reference_sha256": reference_hash}
    if args.arm == "AB":
        report = args.out / "comparison.json"
        save_json(report, {**metadata, **reports})
    else:
        report = args.out / "summary.json"
        save_json(report, {**metadata, **reports["B"]})
    print(report)


if __name__ == "__main__":
    main()
