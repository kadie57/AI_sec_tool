"""Score a saved defensive scan and review against the locked Juliet reference sites."""

from collections import Counter, defaultdict
import csv
from hashlib import sha256
from io import StringIO
import json


def score_juliet(dataset, report):
    manifest = json.loads((dataset / "selection.json").read_text(encoding="utf-8"))
    reference = (dataset / "reference_labels.csv").read_bytes()
    if sha256(reference).hexdigest() != manifest["reference_sha256"]:
        raise ValueError("Nhãn Juliet khác bản đã chốt.")
    rows = list(csv.DictReader(StringIO(reference.decode("utf-8"), newline="")))
    scan = report["scan"]
    sources = {path: digest for path, digest in manifest["file_sha256"].items() if path.endswith(".java")}
    if scan["state"] != "COLLECTED" or scan["source_hashes"] != sources:
        raise ValueError("Báo cáo chưa quét xong hoặc không khớp với snapshot Juliet đã chốt.")

    sites_by_file = defaultdict(list)
    for index, row in enumerate(rows):
        lines = set(map(int, row["match_lines"].split(";")))
        sites_by_file[row["path"], row["evaluation_cwe"]].append((index, lines))
    detected = set()
    matched, unmatched = [], []
    reviews_by_cwe = defaultdict(Counter)
    for issue in report["issues"]:
        if not issue["supported"]:
            continue
        start = issue.get("line")
        last = issue.get("end_line", start)
        candidates = []
        if type(start) is int and type(last) is int and 1 <= start <= last:
            candidates = [index for index, lines in sites_by_file[issue.get("file"), issue["cwe"]]
                          if any(start <= line <= last for line in lines)]
        if len(candidates) != 1:
            unmatched.append({"issue_id": issue["issue_id"], "cwe": issue["cwe"], "path": issue.get("file"),
                              "start_line": start, "end_line": last,
                              "reason": "ambiguous_site" if candidates else "outside_reference_sites"})
            continue
        index, = candidates
        detected.add(index)
        row = rows[index]
        truth = row["real_vulnerability"] == "true"
        status, verdict = issue["status"], issue.get("verdict")
        if status in {"reviewed", "insufficient_evidence"}:
            if verdict == "LIKELY_TP":
                outcome = "TP" if truth else "FP"
            elif verdict == "LIKELY_FP":
                outcome = "FN" if truth else "TN"
            elif verdict == "UNKNOWN":
                outcome = "UNKNOWN_POS" if truth else "UNKNOWN_NEG"
            else:
                raise ValueError(f"Nhãn không hợp lệ ở cảnh báo {issue['issue_id']}.")
        else:
            outcome = status
        reviews_by_cwe[issue["cwe"]][outcome] += 1
        matched.append({"issue_id": issue["issue_id"], "case_id": row["case_id"], "path": row["path"],
                        "method": row["method"], "official_cwe": row["official_cwe"], "cwe": issue["cwe"],
                        "reference_vulnerability": truth, "status": status, "verdict": verdict, "outcome": outcome})

    scans_by_cwe = defaultdict(Counter)
    for index, row in enumerate(rows):
        truth = row["real_vulnerability"] == "true"
        outcome = ("TP" if truth else "FP") if index in detected else ("FN" if truth else "TN")
        scans_by_cwe[row["evaluation_cwe"]][outcome] += 1
    by_cwe = {}
    for cwe, counts in sorted(scans_by_cwe.items()):
        review = reviews_by_cwe[cwe]
        decisions = sum(review[key] for key in ("TP", "TN", "FP", "FN"))
        warnings = review.total()
        by_cwe[cwe] = {
            "detection_by_reference_site": {key: counts[key] for key in ("TP", "FP", "TN", "FN")},
            "review_by_warning": dict(review), "matched_warnings": warnings,
            "decision_coverage": decisions / warnings if warnings else None,
        }
    return {"reference_sha256": manifest["reference_sha256"], "analysis_id": scan["analysis_id"],
            "by_cwe": by_cwe, "matched": matched, "unmatched": unmatched}
