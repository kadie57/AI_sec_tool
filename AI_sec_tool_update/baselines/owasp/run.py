"""Run a read-only comparison against the frozen OWASP BenchmarkJava cohort."""

import argparse
import csv
from hashlib import sha256
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
from zipfile import ZipFile

from analyzers.command_injection.command_support import load_support
from baselines.owasp.score import CODEQL_RULES, sarif_findings, score
from common.joern_project import java_dependencies
from common.run_io import save_json


ROOT = Path(__file__).resolve().parents[2]
RUNS = ROOT / "runs/owasp-baselines"
DATASET = ROOT / "runs/owasp-final-holdout60-20261204"
SONAR = ROOT / "runs/web-20261203T181426Z-fce9a1eb8d5f/report.json"
CODEQL = RUNS / "tools/codeql/codeql"
CODEQL_VERSION = "2.23.2"
IRIS_PYTHON = RUNS / "tools/iris-venv/bin/python"
CATEGORIES = ("CWE-89", "CWE-22", "CWE-78")


def load(path):
    return json.loads(path.read_bytes())


def checksum(path):
    return sha256(path.read_bytes()).hexdigest()


def run_logged(command, log, cwd=None, env=None):
    print(f"{' '.join(map(str, command[:3]))} · {log}", flush=True)
    with log.open("wb") as stream:
        subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, cwd=cwd, env=env, check=True)


def prepare(out, smoke):
    source = load(DATASET / "selection.json")
    labels_file = DATASET / "reference_labels.csv"
    if checksum(labels_file) != source["reference_labels_sha256"]:
        raise ValueError("Nhãn OWASP khác bộ đã chốt.")
    with labels_file.open(newline="", encoding="utf-8") as stream:
        labels = {(row["sample_id"], f"CWE-{row['cwe']}"): row["real_vulnerability"] == "true"
                  for row in csv.DictReader(stream)}
    samples = [{**row, "real_vulnerability": labels[row["sample_id"], row["cwe"]]}
               for row in source["selection"]["samples"]]
    if smoke:
        samples = [next(row for row in samples if (row["cwe"], row["real_vulnerability"]) == (cwe, label))
                   for cwe in CATEGORIES for label in (True, False)]
    source_root = DATASET / source["sources_directory"]
    if any(checksum(source_root / row["path"]) != row["sha256"] for row in samples):
        raise ValueError("Mã Java khác bộ đã chốt.")
    benchmark, commit = Path(source["benchmark_root"]), source["benchmark_commit"]
    support = load_support(benchmark, commit, {row["path"]: {"source": row} for row in samples})
    plan = ROOT / source["preflight"]["classpath_plan"]
    jars = load(plan)["support_classpath"]
    if java_dependencies([Path(entry["path"]) for entry in jars]) != jars:
        raise ValueError("Classpath khác cấu hình đã chốt.")
    report = load(SONAR)
    if report["scan"]["state"] != "COLLECTED" or report["scan"]["benchmark_commit"] != commit or any(
        report["scan"]["source_hashes"].get(row["path"]) != row["sha256"] for row in samples
    ):
        raise ValueError("Lượt SonarQube không khớp bộ mẫu.")

    out.mkdir(parents=True)
    staged = out / "sources"
    for row in samples:
        target = staged / row["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source_root / row["path"], target)
    helpers = {}
    for name, entry in support.items():
        if entry["java"]:
            data = subprocess.check_output(["git", "-C", str(benchmark), "show", f"{commit}:{name}"])
            if sha256(data).hexdigest() != entry["sha256"]:
                raise ValueError(f"Helper khác bản đã chốt: {name}")
            path = staged / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            helpers[name] = entry["sha256"]
    save_json(out / "manifest.json", {"mode": "smoke" if smoke else "full", "benchmark_commit": commit,
                                      "samples": samples, "helpers": helpers, "classpath": jars,
                                      "sonarqube_report": str(SONAR), "sonarqube_analysis": report["scan"]["analysis_id"]})
    findings = ({"path": item["file"], "cwe": item["cwe"], "rule": item["rule"], "line": item["line"]}
                for item in report["issues"] if item["supported"] and item.get("file"))
    paths = {row["path"] for row in samples}
    score(samples, (row for row in findings if row["path"] in paths), out / "sonarqube-score.json", CATEGORIES)
    print(f"{len(samples)} mẫu · {out}")


def verified_inputs(out):
    manifest = load(out / "manifest.json")
    files = {**manifest["helpers"], **{row["path"]: row["sha256"] for row in manifest["samples"]}}
    source = out / "sources"
    actual = {p.relative_to(source).as_posix(): checksum(p) for p in source.rglob("*.java")}
    if files != actual or java_dependencies([Path(row["path"]) for row in manifest["classpath"]]) != manifest["classpath"]:
        raise ValueError("Snapshot Java hoặc classpath đã thay đổi.")
    return manifest


def executable(path):
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError(f"Không tìm thấy chương trình có thể chạy: {path}")
    return path


def codeql(out, binary, ram):
    manifest = verified_inputs(out)
    binary = executable(binary)
    version = json.loads(subprocess.check_output([binary, "version", "--format=json"]))
    if version["version"] != CODEQL_VERSION:
        raise ValueError(f"Cần CodeQL {CODEQL_VERSION}, tìm thấy {version['version']}.")
    database = out / "db"
    source = out / "sources"
    result = out / "codeql.sarif"
    suite = Path(__file__).with_name("injection.qls")
    if result.exists():
        raise ValueError(f"Đã có kết quả tại {result}. Chọn thư mục lượt mới nếu cần chạy lại.")
    resources = ["--threads=1", f"--ram={ram}", f"--common-caches={RUNS / 'tools/codeql-cache'}"]
    if not (out / "codeql-db.json").exists():
        javac = shutil.which("javac")
        if not javac:
            raise ValueError("Cần javac trong PATH.")
        classes = out / "classes"
        classes.mkdir(exist_ok=True)
        argfile = out / "javac.args"
        paths = sorted(source.rglob("*.java"))
        javac_args = ["--release", "8", "-encoding", "UTF-8", "-g", "-proc:none", "-d", str(classes),
                      "-cp", os.pathsep.join(entry["path"] for entry in manifest["classpath"]), *map(str, paths)]
        argfile.write_text("\n".join(json.dumps(arg, ensure_ascii=False) for arg in javac_args) + "\n", encoding="utf-8")
        build = shlex.join([javac, f"@{argfile}"])
        run_logged([binary, "database", "create", database, "--language=java", f"--source-root={source}",
                    f"--command={build}", *resources], out / "codeql-create.log")
        with ZipFile(database / "src.zip") as archive:
            java = {name for name in archive.namelist() if name.endswith(".java")}
        missing = [x["path"] for x in manifest["samples"] if not any(
            name == x["path"] or name.endswith("/" + x["path"]) for name in java
        )]
        if missing:
            raise ValueError(f"CodeQL chưa trích xuất {len(missing)} mẫu: {missing}.")
        save_json(out / "codeql-db.json", {"codeql": version, "verified_samples": len(manifest["samples"])})
    run_logged([binary, "database", "analyze", database, suite, "--format=sarifv2.1.0",
                f"--output={result}", *resources], out / "codeql-analyze.log")
    print(score(manifest["samples"], sarif_findings(load(result), CODEQL_RULES, source),
                out / "codeql-score.json", CATEGORIES))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("prepare", "codeql"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--codeql", type=Path, default=CODEQL)
    parser.add_argument("--ram", type=int, default=3072)
    args = parser.parse_args()
    try:
        if args.stage == "prepare":
            prepare(args.out.resolve(), args.smoke)
        else:
            codeql(args.out.resolve(), args.codeql.resolve(), args.ram)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
