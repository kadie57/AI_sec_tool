"""Recount the authors' published detection flags against the pinned benchmark."""

import argparse
from collections import Counter
import csv
from hashlib import sha256
from io import StringIO
from pathlib import Path
import sys

from common.run_io import save_json


IRIS_COMMIT = "67140e84e6a01da2b44803a6208be2ea7bd4bd51"
BENCHMARK_COMMIT = "698fb7248ae30cb7f7782d59c841f05ad70ea9cc"
PAPER = {
    "CodeQL": {"CWE-022": 22, "CWE-078": 1, "CWE-079": 4, "CWE-094": 0},
    "IRIS+GPT-4": {"CWE-022": 31, "CWE-078": 3, "CWE-079": 13, "CWE-094": 8},
}
COHORT = {"CWE-022": 55, "CWE-078": 13, "CWE-079": 31, "CWE-094": 21}
METADATA_SHA256 = "f409c8cd4ff21268bca7a38193b2abb61f6e8914778cfb10bc2e1c56352d78fa"
RESULT_SHA256 = {
    "CodeQL": "443e51e25db6dec106a75db708b30e703a006d8306ebfa805d6bf6727b2d2689",
    "IRIS+GPT-4": "4180870009ae6f63e537e9791944e30b2f1cabc9cf56cbc2a7e2b202f8069c94",
}


def read_csv(path, expected_hash):
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != expected_hash:
        raise ValueError(f"CSV khác bản công bố tại commit đã khóa: {path}")
    with StringIO(raw.decode("utf-8-sig"), newline="") as stream:
        return list(csv.DictReader(stream))


def indexed(rows, cwe, cve):
    index = {(row[cwe], row[cve]): row for row in rows}
    if len(index) != len(rows):
        raise ValueError(f"Repeated ({cwe}, {cve}) pair.")
    return index


def counts(results, keys):
    cases = Counter(cwe for cwe, _ in keys)
    detected = Counter(key[0] for key in keys if results[key]["Recall"] == "1")
    return {"total": len(keys), "detected": sum(detected.values()),
            "by_cwe": {cwe: {"cases": count, "detected": detected[cwe]} for cwe, count in sorted(cases.items())}}


def audit(upstream, output):
    metadata = upstream / "data/cwe-bench-java/data/project_info.csv"
    cohort = indexed(read_csv(metadata, METADATA_SHA256), "cwe_id", "cve_id")
    if Counter(cwe for cwe, _ in cohort) != COHORT:
        raise ValueError("Benchmark metadata has different CWE counts from the paper.")
    report = {"mode": "published_csv_audit", "iris_commit": IRIS_COMMIT, "benchmark_commit": BENCHMARK_COMMIT,
              "benchmark_metadata": str(metadata), "benchmark_metadata_sha256": METADATA_SHA256,
              "model_id": "gpt-4-0125-preview", "models_called": 0, "methods": {}}
    for tool, paper in PAPER.items():
        path = upstream / "results" / f"{tool}.csv"
        results = indexed(read_csv(path, RESULT_SHA256[tool]), "CWE ID", "CVE")
        if any(row["Recall"] not in {"0", "1"} for row in results.values()):
            raise ValueError(f"Unexpected detection flag in {path}.")
        matched = cohort.keys() & results.keys()
        missing = cohort.keys() - results.keys()
        extra = results.keys() - cohort.keys()
        report["methods"][tool] = {
            "source": str(path), "sha256": RESULT_SHA256[tool],
            "paper": {"total": sum(COHORT.values()), "detected": sum(paper.values()),
                      "by_cwe": {cwe: {"cases": COHORT[cwe], "detected": count} for cwe, count in paper.items()}},
            "published_csv": counts(results, results.keys()), "matched_pinned_cohort": counts(results, matched),
            "missing_from_csv": sorted(missing), "outside_pinned_cohort": [results[key] for key in sorted(extra)],
        }
    save_json(output, report)
    for tool, entry in report["methods"].items():
        summary = ", ".join(f"{label}: {entry[label]['detected']}/{entry[label]['total']}"
                            for label in ("paper", "published_csv", "matched_pinned_cohort"))
        print(f"{tool}: {summary}")
    print(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        audit(args.upstream.resolve(), args.out.resolve())
    except (OSError, ValueError, KeyError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
