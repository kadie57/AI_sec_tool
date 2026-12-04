"""Evaluate the Command review prompt and Joern cross-check on one frozen B bundle."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from common.ollama_review import digest, read, read_results, run_requests
from common.run_io import save_json
from demo_cli import COMMAND_PROMPT, COMMAND_VERIFIED_NEGATIVE_PROFILE, command_review_items

from .command_demo_ab import arm_summary
from .command_evidence_ids import ROLE_PROMPT, VERIFIED_NEGATIVE_PROMPT, VERIFIED_PATH_PROMPT, evidence_schema
from .command_joern_cards import JOERN_CARD_KIND
from .run_command_review import assess, load_labels


STAGES = {
    "prompt": ((COMMAND_PROMPT, False), (ROLE_PROMPT, False)),
    "crosscheck": ((ROLE_PROMPT, False), (ROLE_PROMPT, True)),
    "verified-negative": ((VERIFIED_PATH_PROMPT, True), (VERIFIED_NEGATIVE_PROMPT, True)),
}


def verified_archive(root, rows, system, *, crosscheck=False, evidence_hash):
    manifest, saved = read_results(root / "llm")
    items, plan = command_review_items(rows, system=system, crosscheck_joern=crosscheck)
    if (manifest.get("evidence_sha256") != evidence_hash or manifest.get("prompt_sha256") != digest(system)
            or not manifest.get("model_digest") or saved.keys() != items.keys()):
        raise ValueError("Lượt đã lưu không khớp bộ bằng chứng hoặc prompt đối chiếu")
    records = {}
    for key, (row, request) in items.items():
        index, result = saved[key]
        if (not result or result["request"] != request or index["alert"] != row["alert"]
                or index["source"] != row["source"]["sha256"]):
            raise ValueError(f"Request đã lưu không khớp bằng chứng của {key}")
        records[key] = result
    return (manifest, items, system, evidence_schema, assess, plan), records


def changed_requests(before, after, *, system, crosscheck):
    if before.keys() != after.keys():
        raise ValueError("Hai lượt chọn tập cảnh báo khác nhau")
    changed = set()
    for key, (_, request) in before.items():
        _, updated = after[key]
        if crosscheck:
            a, b = json.loads(request["prompt"]), json.loads(updated["prompt"])
            for card in b["evidence"].values():
                if card.get("kind") == JOERN_CARD_KIND:
                    card.pop("java_crosscheck", None)
                    card["references"].pop("java_value_check", None)
            if a != b or any(request[field] != updated[field] for field in request if field != "prompt"):
                raise ValueError(f"Phần đối chiếu Joern đã thay đổi dữ liệu ngoài thẻ J của {key}")
        elif {**request, "system": system} != updated:
            raise ValueError(f"Lượt thử prompt đã thay đổi dữ liệu ngoài system của {key}")
        if request != updated:
            changed.add(key)
    return changed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-b", type=Path, required=True, help="Lượt B gốc có bằng chứng và phản hồi đã lưu.")
    parser.add_argument("--stage", choices=STAGES, default="prompt")
    parser.add_argument("--compare-with", type=Path, help="Kết quả lượt prompt dùng làm mốc cho crosscheck.")
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    baseline = args.from_b.resolve()
    output = args.out.resolve()
    (before_system, before_crosscheck), (system, after_crosscheck) = STAGES[args.stage]
    crosscheck = before_crosscheck != after_crosscheck
    previous = args.compare_with.resolve() if args.compare_with else baseline
    if (crosscheck != bool(args.compare_with) or args.timeout <= 0
            or any(output.is_relative_to(path) for path in (baseline, previous))):
        parser.error("Crosscheck cần --compare-with từ lượt prompt. Dùng timeout dương và thư mục đầu ra mới.")

    evidence = baseline / "evidence/command_evidence.jsonl"
    raw = evidence.read_bytes()
    metadata = read(evidence.with_name("manifest.json"))
    scan = read(baseline / "collection/manifest.json")
    rows = {row["alert"]["issue_id"]: row for row in map(json.loads, raw.splitlines())}
    evidence_hash = sha256(raw).hexdigest()
    if (metadata.get("state") != "COMPLETED" or metadata.get("evidence_sha256") != evidence_hash
            or metadata.get("analysis_id") != scan["analysis_id"] or metadata.get("issue_count") != len(rows)
            or metadata.get("joern", {}).get("status") != "completed"
            or any(row["source"]["sha256"] != scan["source_hashes"].get(row["source"]["path"]) for row in rows.values())):
        raise ValueError("Cần dùng bằng chứng B hoàn chỉnh trên snapshot đã xác minh")
    labels, label_hash = load_labels(args.reference, scan, rows) if args.reference else ({}, None)
    before, saved = verified_archive(previous, rows, before_system, crosscheck=before_crosscheck,
                                     evidence_hash=evidence_hash)
    previous_manifest, previous_items = before[:2]
    if previous_manifest.get("analysis_id") != scan["analysis_id"]:
        raise ValueError("Lượt đối chiếu thuộc snapshot khác")
    items, plan = command_review_items(rows, system=system, crosscheck_joern=after_crosscheck)
    changed = changed_requests(previous_items, items, system=system, crosscheck=crosscheck)
    config = {key: previous_manifest[key] for key in ("model", "options", "version", "evidence_version", "analysis_id",
               "java_evidence_sha256", "joern_status", "request_profile", "schema_sha256")}
    model_digest = previous_manifest["model_digest"]
    config.update(prompt_sha256=digest(system), evidence_sha256=evidence_hash, review_stage=args.stage,
                  comparison_source=str(previous), frozen_b=str(baseline))
    if args.stage == "verified-negative":
        config["prompt_profile"] = COMMAND_VERIFIED_NEGATIVE_PROFILE
    arm = config, items, system, evidence_schema, assess, plan
    reusable = {key: result for key, result in saved.items()
                if not args.dry_run and key not in changed and "error" not in result}

    output.mkdir()
    output_evidence = output / "evidence"
    output_evidence.mkdir()
    (output_evidence / evidence.name).write_bytes(raw)
    save_json(output_evidence / "manifest.json", metadata)
    collection = output / "collection"
    collection.mkdir()
    for name in ("manifest.json", "issues.json"):
        (collection / name).write_bytes((baseline / "collection" / name).read_bytes())
    save_json(output / "review-plan.json", {"selected": len(items), "cases": plan})
    folder = output / ("dry-run" if args.dry_run else "llm")
    run_requests(items, folder, args.timeout, config, system, evidence_schema, assess,
                 dry_run=args.dry_run, expected_model_digest=model_digest, reused_results=reusable)
    results = {}
    if not args.dry_run:
        _, records = read_results(folder)
        results = {key: result for key, (_, result) in records.items() if result}
    summary = arm_summary(arm, results, labels, dry_run=args.dry_run, reused=reusable)
    baseline_summary = arm_summary(before, saved, labels, dry_run=False)
    baseline_summary["prompt_sha256"] = previous_manifest["prompt_sha256"]
    summary.update(mode="dry-run" if args.dry_run else "ollama", stage=args.stage, changed_requests=len(changed),
                   baseline=baseline_summary, prompt_sha256=digest(system),
                   reference_sha256=label_hash, model_digest=model_digest, evidence_sha256=evidence_hash)
    save_json(output / "summary.json", summary)
    print(output / "summary.json")


if __name__ == "__main__":
    main()
