"""Run the upstream IRIS v2 pipeline on the same CodeQL database as the baseline."""

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
from urllib.request import urlopen

from baselines.owasp.run import CODEQL, IRIS_PYTHON, RUNS, executable, load, run_logged, verified_inputs
from baselines.owasp.score import sarif_findings, score
from common.run_io import save_json


REVISION = "3a12f45750f58135bcc58c7fdf4c20786b600e31"
SLUG = "owasp__BenchmarkJava_NO-CVE_1.2"
MODEL = "qwen2.5-coder:14b-instruct-q4_K_M"
OLLAMA = "http://127.0.0.1:11434"
QUERIES = {
    "22": ("cwe-022wLLM", "java/my-path-injection"),
    "78": ("cwe-078wLLM", "java/my-command-line-injection-extra"),
    "89": ("cwe-089wLLM", "java/my-sql-injection"),
}


def stage(out, upstream, binary, ram):
    workspace = out / "iris-v2"
    workspace.mkdir()
    with tempfile.TemporaryFile() as archive:
        subprocess.run(["git", "-C", str(upstream), "archive", REVISION, "src", "LICENSE",
                        "data/fix_info.csv", "data/project_info.csv"], stdout=archive, check=True)
        archive.seek(0)
        with tarfile.open(fileobj=archive) as contents:
            contents.extractall(workspace, filter="data")
    source = out / "sources"
    for directory, target in (("project-sources", source), ("codeql-dbs", out / "db")):
        parent = workspace / "data" / directory
        parent.mkdir()
        (parent / SLUG).symlink_to(target, target_is_directory=True)
    package_names = workspace / "data/package-names"
    package_names.mkdir()
    packages = {match[1] for p in source.rglob("*.java")
                if (match := re.search(r"(?m)^\s*package\s+([\w.]+)\s*;", p.read_text(encoding="utf-8")))}
    if not packages:
        raise ValueError("Không tìm thấy package Java của tập OWASP.")
    (package_names / f"{SLUG}.txt").write_text("\n".join(sorted(packages)) + "\n", encoding="utf-8")

    # Keep the upstream code intact. Limit evaluator resources and resolve bundled packs locally.
    tools = workspace / "codeql"
    tools.mkdir()
    packs = binary.parent / "qlpacks"
    (tools / "qlpacks").symlink_to(packs, target_is_directory=True)
    wrapper = tools / "codeql"
    command = shlex.quote(str(binary))
    cache = shlex.quote(f"--common-caches={RUNS / 'tools/codeql-cache'}")
    search = shlex.quote(f"--search-path={packs}")
    wrapper.write_text(f'''#!/bin/sh
case "$1 $2" in
  "pack install")
    shift 2
    exec {command} pack install {cache} {search} "$@"
    ;;
  "query run"|"database analyze")
    subcommand="$1"
    action="$2"
    shift 2
    exec {command} "$subcommand" "$action" --threads=1 --ram={ram} {cache} {search} "$@"
    ;;
esac
exec {command} "$@"
''', encoding="utf-8")
    wrapper.chmod(0o755)
    return workspace


def entry(workspace, query, phase):
    sys.path[:0] = [str(workspace), str(workspace / "src")]
    from src.iris import SAPipeline

    if phase == "review":
        from models import ollama
        ollama._model_name_map["ollama-qwen-coder"] = MODEL
    pipeline = SAPipeline(SLUG, query, run_id="owasp", llm="ollama-qwen-coder", seed=42,
                          num_threads=1, skip_evaluation=True)
    if phase == "extract":
        pipeline.collect_invoked_external_apis()
        pipeline.collect_internal_function_parameters()
        for path in (pipeline.candidate_apis_csv_path, pipeline.source_func_param_candidates_path):
            if not Path(path).is_file():
                raise ValueError(f"IRIS chưa tạo {path}.")
    else:
        pipeline.run()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("stage", "extract", "review"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--upstream", type=Path, default=Path.home() / "iris")
    parser.add_argument("--codeql", type=Path, default=CODEQL)
    parser.add_argument("--python", type=Path, default=IRIS_PYTHON)
    parser.add_argument("--cwe", choices=tuple(QUERIES), default="22")
    parser.add_argument("--ram", type=int, default=3072)
    args = parser.parse_args()
    out = args.out.resolve()
    try:
        manifest = verified_inputs(out)
        binary = executable(args.codeql.resolve())
        if args.phase == "stage":
            print(stage(out, args.upstream.resolve(), binary, args.ram))
            return 0
        if not (out / "codeql-db.json").is_file() or not (out / "db/db-java").is_dir():
            raise ValueError("Cần tạo database CodeQL và kiểm tra độ phủ mẫu trước.")
        workspace = out / "iris-v2"
        if not (workspace / "src/iris.py").is_file():
            raise ValueError("Cần chạy bước stage của IRIS trước.")
        query, rule = QUERIES[args.cwe]
        python = executable(args.python.absolute())
        logs = out / f"iris-{args.cwe}-{args.phase}.log"
        env = {**os.environ, "OLLAMA_HOST": OLLAMA, "PYTHONDONTWRITEBYTECODE": "1"}
        if args.phase == "review":
            result = workspace / "output" / SLUG / "owasp" / f"{query}-posthoc-filter" / "results.sarif"
            if result.exists():
                raise ValueError(f"Đã có kết quả IRIS tại {result}.")
            with urlopen(f"{OLLAMA}/api/tags", timeout=5) as response:
                models = json.load(response)["models"]
            digest = next((model["digest"] for model in models if model.get("name") == MODEL), None)
            if not digest:
                raise ValueError(f"Ollama thiếu model {MODEL}.")
            save_json(out / f"iris-{args.cwe}-config.json",
                      {"revision": REVISION, "query": query, "model": MODEL, "model_digest": digest, "seed": 42})
        command = [python, "-B", "-c",
                   "from pathlib import Path; from sys import argv; from baselines.owasp.iris import entry; "
                   "entry(Path(argv[1]), argv[2], argv[3])", workspace, query, args.phase]
        run_logged(command, logs, cwd=Path(__file__).resolve().parents[2], env=env)
        if args.phase == "review":
            cwe = f"CWE-{args.cwe}"
            comparison = score(manifest["samples"], sarif_findings(load(result), {rule: cwe}, out / "sources"),
                               out / f"iris-{args.cwe}-score.json", (cwe,))
            print(comparison)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
