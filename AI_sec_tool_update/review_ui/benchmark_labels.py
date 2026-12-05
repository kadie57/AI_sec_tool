"""Score web review results against verified benchmark snapshots."""

from collections import Counter
import csv
from functools import lru_cache
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import re
import subprocess

from common.juliet_labels import score_juliet


BENCHMARK_SAMPLE = re.compile(r"src/main/java/org/owasp/benchmark/testcode/BenchmarkTest[0-9]{5}\.java")
VERDICTS = {"LIKELY_TP", "LIKELY_FP", "UNKNOWN"}


def benchmark_root():
    return Path(os.getenv("REVIEW_BENCHMARK_ROOT", Path.home() / "AI_sec_benchmarks" / "BenchmarkJava"))


def git_blob(repo, commit, file):
    return subprocess.run(["git", "-C", str(repo), "show", f"{commit}:{file}"],
                          check=True, capture_output=True, timeout=5).stdout


@lru_cache(maxsize=4)
def expected_labels(repo, commit):
    raw = git_blob(repo, commit, "expectedresults-1.2.csv")
    return {(row[0], f"CWE-{row[3]}"): row[2] == "true"
            for row in csv.reader(raw.decode("utf-8-sig").splitlines())
            if len(row) >= 4 and row[2] in {"true", "false"}}


@lru_cache(maxsize=2048)
def source_digest(repo, commit, file):
    return sha256(git_blob(repo, commit, file)).hexdigest()


def owasp_scores(report, repo):
    scan = report.get("scan", {})
    commit = scan.get("benchmark_commit")
    total, by_cwe = Counter(), {}
    if (scan.get("state") != "COLLECTED" or not isinstance(commit, str)
            or not re.fullmatch(r"[0-9a-f]{40}", commit)):
        return total, by_cwe
    try:
        labels = expected_labels(repo, commit)
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return total, by_cwe

    hashes = scan.get("source_hashes", {})
    for row in report.get("issues", []):
        file = row.get("file", "")
        if not row.get("supported") or not BENCHMARK_SAMPLE.fullmatch(file):
            continue
        key = PurePosixPath(file).stem, row.get("cwe")
        if key not in labels or file not in hashes:
            continue
        try:
            if source_digest(repo, commit, file) != hashes[file]:
                continue
        except (OSError, subprocess.SubprocessError):
            continue

        stats = Counter(known=1)
        verdict = row.get("verdict")
        if row.get("status") in {"reviewed", "insufficient_evidence"} and verdict in VERDICTS:
            stats["scored"] = 1
            if verdict == "UNKNOWN":
                stats["unknown"] = 1
            elif (verdict == "LIKELY_TP") == labels[key]:
                stats["matched"] = 1
        total.update(stats)
        by_cwe.setdefault(key[1], Counter()).update(stats)
    return total, by_cwe


def juliet_scores(report, dataset):
    total, by_cwe, verdicts = Counter(), {}, {}
    if report.get("scan", {}).get("state") != "COLLECTED":
        return total, by_cwe, verdicts
    try:
        scored = score_juliet(dataset, report)
    except (OSError, ValueError, KeyError, TypeError):
        return total, by_cwe, verdicts

    total["unmatched"] = len(scored["unmatched"])
    for row in scored["matched"]:
        stats = Counter(known=1)
        outcome = row["outcome"]
        if outcome in {"TP", "TN", "FP", "FN", "UNKNOWN_POS", "UNKNOWN_NEG"}:
            stats["scored"] = 1
            if outcome in {"TP", "TN"}:
                stats["matched"] = 1
                verdicts[row["issue_id"]] = "Khớp nhãn Juliet"
            elif outcome in {"FP", "FN"}:
                verdicts[row["issue_id"]] = "Lệch nhãn Juliet"
            else:
                stats["unknown"] = 1
        total.update(stats)
        by_cwe.setdefault(row["cwe"], Counter()).update(stats)
    return total, by_cwe, verdicts
