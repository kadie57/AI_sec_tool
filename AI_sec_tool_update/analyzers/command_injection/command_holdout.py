"""Freeze and evaluate an independent OWASP BenchmarkJava CWE-78 split."""

import argparse
from collections import Counter
import csv
from getpass import getpass
from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess
from uuid import uuid4

import requests

from common.joern_project import java_dependencies
from common.ollama_review import MODEL, OPTIONS, digest, read, run_requests
from common.run_io import redact, run_command, save_json
from common.sonar_collection import SonarClient
from analyzers.path_traversal.run_owasp_path_holdout import SONAR_URL, post, scanner_command, verify_profile

from .command_evidence_ids import EVIDENCE_PROFILE, EVIDENCE_PROMPT, EVIDENCE_SCHEMA, EVIDENCE_VERSION, evidence_schema
from .command_focused_review import plan_focused_reviews
from .command_project_flow import prepare_project_flows
from .command_support import load_support, stage_support
from .run_command_review import (
    CONTEXTUAL_LAYOUT, RULES, VERSION, assess, load_collection, load_labels, plan_requests, prepare_evidence, score_reviews,
    write_evidence,
)


ROOT = Path(__file__).resolve().parents[2]
USED = ROOT / "datasets/owasp/used-samples.json"
DEVELOPMENT = ROOT / "datasets/owasp/collections/holdout60"
BENCHMARK = Path.home() / "AI_sec_benchmarks/BenchmarkJava"
RULE = "findsecbugs:COMMAND_INJECTION"
SEED = "owasp-cwe78-independent-v1"
SAMPLE = re.compile(r"BenchmarkTest[0-9]{5}")
SOURCE_DIR = Path("src/main/java/org/owasp/benchmark/testcode")


def file_sha(path):
    return sha256(path.read_bytes()).hexdigest()


def review_configuration():
    return {"evidence_version": VERSION, "version": EVIDENCE_VERSION, "request_profile": EVIDENCE_PROFILE,
            "model": MODEL, "options": OPTIONS, "prompt_sha256": digest(EVIDENCE_PROMPT),
            "schema_sha256": digest(EVIDENCE_SCHEMA)}


def freeze(benchmark, classpath_file, development_run, output, quota, *, seed=SEED, exclude_plans=()):
    dev = read(DEVELOPMENT / "manifest.json")
    review = read(development_run / "llm/manifest.json")
    commit = dev["benchmark_commit"]
    if (review["analysis_id"] != dev["analysis_id"] or review["model"] != MODEL or review["options"] != OPTIONS
            or not review.get("model_digest") or not re.fullmatch(r"[a-f0-9]{40}", commit)):
        raise ValueError("Lượt phát triển hoặc commit không khớp cấu hình đã chốt.")

    def source_at_commit(name):
        result = subprocess.run(["git", "-C", str(benchmark), "show", f"{commit}:{name}"],
                                capture_output=True, check=True, timeout=60)
        return result.stdout

    classpath = read(classpath_file)["support_classpath"]
    if java_dependencies([Path(item["path"]) for item in classpath]) != classpath:
        raise ValueError("Classpath khác bản đã khóa.")
    excluded = set(read(USED)["ids"])
    excluded.update(Path(name).stem for name in dev["source_hashes"])
    excluded_hashes = set(dev["source_hashes"].values())
    exclusion_inputs = {}
    for path in exclude_plans:
        raw_plan = path.read_bytes()
        saved = read(path)
        if saved["benchmark_commit"] != commit:
            raise ValueError("Kế hoạch loại trừ phải thuộc cùng commit BenchmarkJava.")
        blocked = saved["source_hashes"]
        excluded.update(Path(name).stem for name in blocked)
        excluded_hashes.update(blocked.values())
        exclusion_inputs[str(path.resolve())] = sha256(raw_plan).hexdigest()
    for report in (ROOT / "runs").glob("owasp-cwe78-*/summary.json"):
        excluded.update(case["sample"] for case in read(report).get("qwen", {}).get("cases", []))
    raw = source_at_commit("expectedresults-1.2.csv")
    groups = {"true": [], "false": []}
    for row in csv.reader(raw.decode("utf-8-sig").splitlines()):
        if len(row) < 4:
            continue
        sample, category, label, cwe = (part.strip() for part in row[:4])
        if category == "cmdi" and cwe == "78" and SAMPLE.fullmatch(sample) and sample not in excluded:
            groups[label].append(sample)
    if any(len(values) < quota for values in groups.values()):
        raise ValueError("Không đủ mẫu CWE-78 mới cho cả hai nhãn.")
    output.mkdir()
    labels, hashes = {}, {}
    for label, candidates in groups.items():
        ordered = sorted(candidates, key=lambda name: sha256(f"{seed}|{label}|{name}".encode()).hexdigest())
        taken = 0
        for sample in ordered:
            path = SOURCE_DIR / f"{sample}.java"
            source = source_at_commit(path)
            checksum = sha256(source).hexdigest()
            if checksum in excluded_hashes or checksum in hashes.values():
                continue
            labels[sample] = {"category": "cmdi", "cwe": "78", "real_vulnerability": label == "true"}
            hashes[path.as_posix()] = checksum
            dest = output / "sources" / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(source)
            taken += 1
            if taken == quota:
                break
        if taken != quota:
            raise ValueError("Không đủ mã nguồn CWE-78 duy nhất.")
    reference = output / "reference_labels.json"
    save_json(reference, {"labels": labels})
    save_json(output / "plan.json", {
        "state": "PLANNED_NOT_SCANNED", "benchmark_commit": commit, "reference_csv_sha256": sha256(raw).hexdigest(),
        "reference_labels_sha256": file_sha(reference), "source_hashes": hashes, "support_classpath": classpath,
        "selection": {"seed": seed, "quota_per_label": quota, "excluded_sample_count": len(excluded),
                      "excluded_plans_sha256": exclusion_inputs},
        "development_project": dev["project"], "model_digest": review["model_digest"], "command_rule": RULE,
        "review": review_configuration(),
    })
    print(output / "plan.json")


def check_plan(folder):
    plan = read(folder / "plan.json")
    sources = folder / "sources"
    reference = folder / "reference_labels.json"
    actual = {p.relative_to(sources).as_posix(): file_sha(p) for p in sources.rglob("*.java")}
    labels = read(reference)["labels"]
    quota = plan["selection"]["quota_per_label"]
    if (plan["state"] != "PLANNED_NOT_SCANNED" or plan["command_rule"] != RULE
            or actual != plan["source_hashes"] or file_sha(reference) != plan["reference_labels_sha256"]
            or set(labels) != {Path(path).stem for path in actual}
            or any(row["category"] != "cmdi" or row["cwe"] != "78" or type(row["real_vulnerability"]) is not bool
                   for row in labels.values())
            or Counter(row["real_vulnerability"] for row in labels.values()) != {True: quota, False: quota}
            or not re.fullmatch(r"[a-f0-9]{64}", plan["model_digest"])):
        raise ValueError("Tập CWE-78 khác nguồn, nhãn hoặc model đã chốt.")
    if "review" in plan and plan["review"] != review_configuration():
        raise ValueError("Phiên bản hoặc cấu hình thẩm định khác kế hoạch holdout đã chốt.")
    jars = [Path(entry["path"]) for entry in plan["support_classpath"]]
    if java_dependencies(jars) != plan["support_classpath"]:
        raise ValueError("Classpath khác bản đã khóa.")
    return plan, sources, reference, jars


def compile_holdout(benchmark, plan, sources, jars, out):
    rows = {path: {"source": {"path": path, "sha256": sha}} for path, sha in plan["source_hashes"].items()}
    support = load_support(benchmark, plan["benchmark_commit"], rows)
    root, classes = out / "helpers", out / "classes"
    paths = stage_support(support, root)
    classes.mkdir()
    run_command(["javac", "--release", "8", "-encoding", "UTF-8", "-proc:none", "-g", "-cp",
                 os.pathsep.join(map(str, jars)), "-d", str(classes),
                 *[str(sources / name) for name in rows], *[str(root / name) for name in paths]],
                out / "javac.log", 180, cwd=out)
    return classes, support


def collect(plan, sources, jars, classes, output, token):
    output.mkdir()
    project = f"thesis_owasp_cwe78_{uuid4().hex[:12]}"
    scanner = scanner_command(output)
    client = SonarClient(SONAR_URL, token)
    with client.session:
        client.session.trust_env = False
        if not client.get("/api/authentication/validate").get("valid"):
            raise ValueError("SonarQube User token không hợp lệ.")
        profiles = client.get("/api/qualityprofiles/search", {"language": "java", "project": plan["development_project"]})
        java, = [item for item in profiles["profiles"] if item["language"] == "java"]
        profile = verify_profile(client, {"key": java["key"], "name": java["name"],
                                         "rulesUpdatedAt": java.get("rulesUpdatedAt")}, RULE)
        post(client, "/api/projects/create", project=project, name=project, visibility="private")
        post(client, "/api/qualityprofiles/add_project", language="java", qualityProfile=profile["name"], project=project)
        metadata = output / "report-task.txt"
        previous = os.environ.get("SONAR_TOKEN")
        os.environ["SONAR_TOKEN"] = token
        try:
            run_command([*scanner, f"-Dsonar.host.url={SONAR_URL}", f"-Dsonar.projectKey={project}",
                         f"-Dsonar.projectBaseDir={sources}", "-Dsonar.sources=src/main/java", "-Dsonar.java.source=8",
                         "-Dsonar.sourceEncoding=UTF-8", "-Dsonar.scm.disabled=true", "-Dsonar.scm.exclusions.disabled=true",
                         f"-Dsonar.java.binaries={classes}", f"-Dsonar.java.libraries={','.join(map(str, jars))}",
                         f"-Dsonar.working.directory={output / 'scannerwork'}",
                         f"-Dsonar.scanner.metadataFilePath={metadata}"], output / "scanner.log", 1200, cwd=sources)
        finally:
            if previous is None:
                os.environ.pop("SONAR_TOKEN", None)
            else:
                os.environ["SONAR_TOKEN"] = previous
        properties = dict(line.split("=", 1) for line in metadata.read_text().splitlines() if "=" in line)
        task = client.wait_for_analysis(properties["ceTaskId"])
        expected = {f"{project}:{name}" for name in plan["source_hashes"]}
        scans = client.get("/api/components/tree", {"component": project, "qualifiers": "FIL", "strategy": "leaves", "ps": 100})
        if (task.get("componentKey") != project or not task.get("analysisId")
                or {item["key"] for item in scans["components"]} != expected
                or verify_profile(client, profile, RULE, project) != profile):
            raise ValueError("Lượt quét không khớp bộ nguồn hoặc Java Quality Profile.")
        issues = client.fetch_issues(project, output)
        latest = client.get("/api/project_analyses/search", {"project": project, "ps": 1})["analyses"]
        if any(issue["component"] not in expected for issue in issues) or not latest or latest[0]["key"] != task["analysisId"]:
            raise ValueError("Cảnh báo SonarQube không thuộc lần quét đã xác minh.")
    save_json(output / "issues.json", {"issues": issues})
    save_json(output / "manifest.json", {"state": "COLLECTED", "analysis_id": task["analysisId"], "project": project,
                                        "benchmark_commit": plan["benchmark_commit"], "source_hashes": plan["source_hashes"],
                                        "sonar_java_profile": profile, "issue_count": len(issues)})
    return issues


def evaluate(plan, sources, reference, support, output, issues, timeout, *, joern_image_id=None):
    labels = {sample: row["real_vulnerability"] for sample, row in read(reference)["labels"].items()}
    warned = {Path(issue["component"]).stem for issue in issues if issue["rule"] in RULES}
    coverage = Counter(("TP" if labels[sample] else "FP") if sample in warned else ("FN" if labels[sample] else "TN")
                       for sample in labels)
    report = {"state": "COMPLETED", "samples": len(labels), "sonarqube_sample_counts": dict(coverage),
              "reference_sha256": file_sha(reference), "model_digest": plan["model_digest"]}
    warning_outcomes = Counter()
    if warned:
        scan, rows, hashes = load_collection(output / "collection", sources)
        _, label_hash = load_labels(reference, scan, rows)
        evidence = prepare_evidence(rows, output / "evidence", plan["support_classpath"], value_evidence=True,
                                    support=support)
        if joern_image_id:
            report["joern"] = prepare_project_flows(rows, sources, scan["source_hashes"], plan["support_classpath"],
                                                    support, evidence.parent / "joern", joern_image_id)
            write_evidence(rows, evidence.parent)
        base = plan_requests(rows, CONTEXTUAL_LAYOUT)
        candidates = {issue: {"assessment": {"verdict": "UNKNOWN"}} for issue in rows}
        items, entries = plan_focused_reviews(base, candidates, evidence_schema, use_evidence_ids=True,
                                              evidence_version=EVIDENCE_VERSION)
        config = {"model": MODEL, "options": OPTIONS, "analysis_id": scan["analysis_id"],
                  "version": EVIDENCE_VERSION, "prompt_sha256": digest(EVIDENCE_PROMPT),
                  "schema_sha256": digest(EVIDENCE_SCHEMA), "request_profile": EVIDENCE_PROFILE,
                  "source_model_digest": plan["model_digest"], "evidence_sha256": file_sha(evidence)}
        save_json(evidence.parent / "manifest.json", {
            "state": "COMPLETED", "analysis_id": scan["analysis_id"], "version": VERSION,
            "evidence_layout": CONTEXTUAL_LAYOUT, "evidence_sha256": config["evidence_sha256"],
            "collection_hashes": hashes, "issue_count": len(rows),
            **({"joern": report["joern"]} if "joern" in report else {}),
        })
        deferred = [entry for entry in entries if not entry["selected"]]
        save_json(output / "review-plan.json", {**config, "selected": len(items), "deferred": len(deferred), "cases": entries})
        report.update(warnings=len(rows), warnings_deferred=len(deferred), model_calls=len(items))
        warning_outcomes.update("UNKNOWN_POS" if labels[entry["sample"]] else "UNKNOWN_NEG" for entry in deferred)
        if items:
            run_requests(items, output / "llm", timeout, config, EVIDENCE_PROMPT, evidence_schema, assess,
                         expected_model_digest=plan["model_digest"])
            report["qwen"] = score_reviews(items, output / "llm", labels)
            warning_outcomes.update(report["qwen"]["counts"])
        report["reference_sha256"] = label_hash
    else:
        report.update(warnings=0, warnings_deferred=0, model_calls=0)
    report.update(warning_outcomes=dict(warning_outcomes),
                  correct_warnings=warning_outcomes["TP"] + warning_outcomes["TN"])
    save_json(output / "summary.json", report)
    print(output / "summary.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benchmark-root", type=Path, default=BENCHMARK)
    steps = parser.add_subparsers(dest="step", required=True)
    freeze_args = steps.add_parser("freeze")
    freeze_args.add_argument("--classpath-plan", type=Path, required=True)
    freeze_args.add_argument("--development-run", type=Path, required=True)
    freeze_args.add_argument("--out", type=Path, required=True)
    freeze_args.add_argument("--per-label", type=int, default=10, choices=range(1, 51), metavar="1–50")
    freeze_args.add_argument("--seed", default=SEED)
    freeze_args.add_argument("--exclude-plan", type=Path, action="append", default=[],
                             help="Loại toàn bộ mẫu trong một kế hoạch trước, gồm các ca bị hoãn.")
    check = steps.add_parser("check")
    run = steps.add_parser("run")
    for command in (check, run):
        command.add_argument("holdout", type=Path)
        command.add_argument("--out", type=Path, required=True)
    run.add_argument("--timeout", type=int, default=900)
    run.add_argument("--joern-image-id", help="Ảnh Joern cục bộ đã khóa bằng sha256.")
    args = parser.parse_args()
    output = args.out.resolve()
    if args.step == "freeze":
        freeze(args.benchmark_root.resolve(), args.classpath_plan, args.development_run, output, args.per_label,
               seed=args.seed, exclude_plans=args.exclude_plan)
        return
    holdout = args.holdout.resolve()
    if output.is_relative_to(holdout):
        raise ValueError("Lưu kết quả bên ngoài thư mục tập holdout đã chốt.")
    plan, sources, reference, jars = check_plan(holdout)
    token = None
    if args.step == "run":
        if args.timeout <= 0:
            parser.error("--timeout phải lớn hơn 0")
        token = os.getenv("SONAR_TOKEN") or getpass("Nhập SonarQube User token (không hiện ký tự): ")
        if not token:
            raise ValueError("Cần SonarQube User token.")
    output.mkdir()
    classes, support = compile_holdout(args.benchmark_root.resolve(), plan, sources, jars, output)
    if args.step == "check":
        print(f"Đã kiểm tra hash và biên dịch {len(plan['source_hashes'])} mẫu CWE-78.")
        return
    issues = collect(plan, sources, jars, classes, output / "collection", token)
    check_plan(holdout)
    evaluate(plan, sources, reference, support, output, issues, args.timeout, joern_image_id=args.joern_image_id)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError, requests.RequestException, subprocess.SubprocessError) as error:
        raise SystemExit(redact(str(error))) from None
