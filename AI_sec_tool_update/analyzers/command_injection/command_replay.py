"""Audit saved Command Injection responses against a freshly built evidence bundle."""

from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from common.ollama_review import decode_response, digest, read, read_results, validate


def classification_outcome(verdict, label):
    if verdict == "LIKELY_TP":
        return "TP" if label else "FP"
    if verdict == "LIKELY_FP":
        return "FN" if label else "TN"
    return verdict + ("_POS" if label else "_NEG")


def _references(response, original, current):
    original_files = {file["file_id"]: file for file in (original["source"], *original.get("helpers", []))}
    current_files = {(file["path"], file["sha256"]): file for file in (current["source"], *current["helpers"])}
    applicable, missing = [], []
    for ref in response["citations"]:
        source = original_files[ref["file_id"]]
        destination = current_files.get((source["path"], source["sha256"]))
        offset = ref["line"] - 1
        if (destination is None or offset >= len(destination["lines"])
                or destination["lines"][offset] != source["lines"][offset]):
            missing.append(ref)
        else:
            applicable.append({"file_id": destination["file_id"], "line": ref["line"]})
    return applicable, missing


def replay_reviews(previous, items, labels, reference_hash, config, assess):
    manifest, archived = read_results(previous / "llm")
    summary = read(previous / "summary.json")
    evidence = (previous / "evidence/command_evidence.jsonl").read_bytes()
    if (manifest["analysis_id"] != config["analysis_id"]
            or manifest["evidence_sha256"] != sha256(evidence).hexdigest()
            or summary["state"] != "COMPLETED" or summary["reference_sha256"] != reference_hash
            or summary["qwen"]["model_digest"] != manifest["model_digest"]):
        raise ValueError("Provenance of the saved Command Injection run differs.")
    lines = evidence.splitlines()
    original = {row["alert"]["issue_id"]: row for row in map(json.loads, lines)}
    outcomes = {case["issue_id"]: case for case in summary["qwen"]["cases"]}
    if (not (len(lines) == len(manifest["cases"]) == len(summary["qwen"]["cases"]) == len(items))
            or not (original.keys() == archived.keys() == outcomes.keys() == items.keys())
            or any(record is None for _, record in archived.values())):
        raise ValueError("Saved Command Injection run does not cover the same warnings.")

    cases = []
    for issue, (row, _) in items.items():
        index, raw = archived[issue]
        old_row = original[issue]
        sample = Path(row["source"]["path"]).stem
        previous_case = outcomes[issue]
        label = labels[sample]
        if (index["alert"] != row["alert"] or old_row["alert"] != row["alert"]
                or index["source"] != row["source"]["sha256"] or old_row["source"] != row["source"]
                or previous_case["sample"] != sample or previous_case["reference_vulnerability"] is not label):
            raise ValueError(f"Saved warning or source differs: {issue}")

        case = {"issue_id": issue, "sample": sample, "reference_vulnerability": label,
                "previous_outcome": previous_case["outcome"], "request_sha256": index["request_sha256"],
                "response_sha256": digest(raw["ollama_response"]) if "ollama_response" in raw else None}
        try:
            response = decode_response(raw)
            if not isinstance(response, dict):
                raise ValueError("Invalid JSON fields")
            old_assessment = {key: value for key, value in response.items() if key != "path_ids"}
            validate(old_assessment, {**old_row, "helpers": old_row.get("helpers", [])}, bind_warning_citation=True)
            case.update(model_verdict=response["verdict"], model_citations=response["citations"])
            citations, missing = _references(response, old_row, row)
            if missing:
                case["unavailable_citations"] = missing
            checked = {}
            assess(checked, row, archived_response={**old_assessment, "citations": citations})
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            case.update(verdict="ERROR", error=str(error))
        else:
            case.update(verdict=checked["assessment"]["verdict"],
                        evidence_validation=checked["evidence_validation"],
                        assessed_citations=checked["assessment"]["citations"])
            if "warning_citation_added" in checked:
                case["warning_citation_added"] = checked["warning_citation_added"]
        case["outcome"] = classification_outcome(case["verdict"], label)
        cases.append(case)

    counts = Counter(case["outcome"] for case in cases)
    reasons = Counter(case["evidence_validation"]["reason"] for case in cases if "evidence_validation" in case)
    retained = sum(case["previous_outcome"] in {"TP", "TN"} and case["outcome"] == case["previous_outcome"] for case in cases)
    withheld_correct = sum(case["previous_outcome"] in {"TP", "TN"} and case["verdict"] == "UNKNOWN" for case in cases)
    withheld_incorrect = sum(case["previous_outcome"] in {"FP", "FN"} and case["verdict"] == "UNKNOWN" for case in cases)
    return {"state": "COMPLETED", "mode": "offline_replay", "version": config["version"],
            "previous_run": str(previous), "previous_model_digest": manifest["model_digest"],
            "previous_evidence_sha256": manifest["evidence_sha256"], "evidence_sha256": config["evidence_sha256"],
            "reference_sha256": reference_hash, "warnings": len(cases),
            "counts": dict(counts), "raw_model_verdicts": dict(Counter(case.get("model_verdict", "ERROR") for case in cases)),
            "retained_correct": retained, "withheld_correct": withheld_correct, "withheld_incorrect": withheld_incorrect,
            "evidence_reasons": dict(reasons), "cases": cases}
