"""Score findings using the frozen OWASP Java file and its expected CWE."""

from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlsplit

from common.run_io import save_json


CODEQL_RULES = {
    "java/sql-injection": "CWE-89",
    "java/path-injection": "CWE-22",
    "java/command-line-injection": "CWE-78",
}


def sarif_findings(document, rules, source):
    if document.get("version") != "2.1.0" or not document.get("runs"):
        raise ValueError("Expected a nonempty list of SARIF 2.1.0 runs.")
    for run in document["runs"]:
        if not isinstance(run.get("results"), list):
            raise ValueError("SARIF run has no results list.")
        if any(not call.get("executionSuccessful", True) for call in run.get("invocations", [])):
            raise ValueError("SARIF includes a failed invocation.")
        artifacts = run.get("artifacts", [])
        for result in run["results"]:
            rule = result.get("ruleId")
            if rule not in rules:
                raise ValueError(f"Unexpected SARIF rule {rule!r}.")
            locations = result.get("locations", [])
            physical = locations[0].get("physicalLocation", {}) if locations else {}
            artifact = physical.get("artifactLocation", {})
            uri = artifact.get("uri")
            if not uri and type(index := artifact.get("index")) is int and 0 <= index < len(artifacts):
                uri = artifacts[index].get("location", {}).get("uri")
            if not uri:
                raise ValueError(f"Missing primary location for {rule}.")
            location = Path(unquote(urlsplit(uri).path))
            if location.is_absolute():
                location = location.relative_to(source) if location.is_relative_to(source) else location
            yield {"path": location.as_posix(), "cwe": rules[rule], "rule": rule,
                   "line": physical.get("region", {}).get("startLine")}


def score(samples, findings, output, cwes):
    selected = {(row["path"], row["cwe"]): row for row in samples if row["cwe"] in cwes}
    matched = Counter()
    evidence, outside = [], []
    for finding in findings:
        key = finding["path"], finding["cwe"]
        if key in selected:
            matched[key] += 1
            evidence.append({**finding, "real_vulnerability": selected[key]["real_vulnerability"]})
        else:
            outside.append(finding)
    cases = []
    by_cwe = {cwe: dict.fromkeys(("TP", "FP", "TN", "FN"), 0) for cwe in sorted(cwes)}
    for key, sample in selected.items():
        hit = matched[key] > 0
        verdict = ("TP" if hit else "FN") if sample["real_vulnerability"] else ("FP" if hit else "TN")
        by_cwe[sample["cwe"]][verdict] += 1
        cases.append({**sample, "findings": matched[key], "result": verdict})
    save_json(output, {"unit": "sample_and_cwe", "by_cwe": by_cwe, "samples": cases,
                       "matched_findings": evidence, "outside_scope": outside})
    return by_cwe
