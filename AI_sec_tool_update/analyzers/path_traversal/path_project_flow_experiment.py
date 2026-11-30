"""Add Joern flow candidates to a frozen CWE-22 evidence export."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess

from common.joern_project import run_joern_script, stage_classpath, stage_snapshot
from common.ollama_review import digest
from common.run_io import save_json
from common.source_text import mask_java

from .evidence import path_cpg, path_source_specs
from .prepare_path_evidence import FACTORY_DISPATCH, LOCAL_FLOW, PROBE, VERSION, load_collection


PROJECT_VERSION = "path-evidence-project-v1"
VALUE_PROJECT_VERSION = "path-evidence-project-value-v1"
PROJECT_VERSIONS = {PROJECT_VERSION, VALUE_PROJECT_VERSION}
JAVA_ROOT = "src/main/java/"


def stage_helpers(repo, commit, files, project):
    if not re.fullmatch(r"[a-f0-9]{40}", commit or ""):
        raise ValueError("The collection must specify a full BenchmarkJava commit.")

    def git(*args):
        return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, timeout=60).stdout

    def source_at_commit(name):
        return git("show", f"{commit}:{name}")

    sample_paths = set()
    for name, info in files.items():
        if JAVA_ROOT not in name:
            raise ValueError(f"Cannot locate source in the pinned BenchmarkJava tree: {name}")
        relative = JAVA_ROOT + name.split(JAVA_ROOT, 1)[1]
        if sha256(source_at_commit(relative)).hexdigest() != info["sha256"]:
            raise ValueError(f"Collection source differs from the pinned BenchmarkJava commit: {name}")
        sample_paths.add(relative)

    paths = git("ls-tree", "-rz", "--name-only", commit, "--", JAVA_ROOT).decode("utf-8").split("\0")
    helpers = {}
    for name in paths:
        relative = Path(name)
        if (not name.startswith(JAVA_ROOT) or relative.suffix != ".java" or name in sample_paths
                or "testcode" in relative.parts):
            continue
        if relative.as_posix() != name or ".." in relative.parts or any(c in name for c in "\t\r\n"):
            raise ValueError(f"Invalid helper path in the pinned repository: {name}")
        raw = source_at_commit(name)
        staged = project / relative
        source = mask_java(raw.decode("utf-8"))
        staged.parent.mkdir(parents=True, exist_ok=True)
        with staged.open("x", encoding="utf-8") as stream:
            stream.write(source)
        helpers[name] = {"path": name, "kind": "JAVA", "sha256": sha256(raw).hexdigest(), "masked_source": source}
    return helpers


def load_baseline(evidence, collection, source_root):
    scan, verified, hashes = load_collection(collection, source_root)
    baseline = json.loads((evidence.parent / "manifest.json").read_bytes())
    if (baseline["state"] != "COMPLETED" or baseline["version"] != VERSION
            or baseline["collection_hashes"] != hashes or baseline["analysis_id"] != scan["analysis_id"]):
        raise ValueError("Use completed same-method evidence from this exact SonarQube collection.")
    raw = evidence.read_bytes()
    rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    seen = set()
    for row in rows:
        issue = row["alert"]["issue_id"]
        if issue in seen or issue not in verified or any(row[key] != value for key, value in verified[issue].items()):
            raise ValueError(f"Base evidence differs from the verified source or warning: {issue}")
        seen.add(issue)
    if seen != verified.keys() or len(rows) != baseline["issue_count"]:
        raise ValueError("Base evidence does not cover the original CWE-22 warning set.")
    return scan, baseline, rows, sha256(raw).hexdigest()


def factory_properties(repo, commit, files):
    names = {name for file in files.values() for name in re.findall(
        r'getResourceAsStream\s*\(\s*"([A-Za-z0-9_.-]+\.properties)"\s*\)', file["masked_source"])}
    properties = {}
    for name in sorted(names):
        path = f"src/main/resources/{name}"
        result = subprocess.run(["git", "-C", str(repo), "show", f"{commit}:{path}"],
                                capture_output=True, timeout=60)
        if result.returncode or len(result.stdout) > 4096:
            continue
        raw = result.stdout
        if any(byte not in (9, 10, 13) and not 32 <= byte <= 126 for byte in raw):
            continue
        source = raw.decode("ascii")  # The accepted subset has the same values in ISO-8859-1.
        values = set()
        for line in source.splitlines():
            if not line.strip() or line.lstrip().startswith(("#", "!")):
                continue
            match = path_cpg.PROPERTY_LINE.fullmatch(line)
            if not match or match[1] in values:
                break
            values.add(match[1])
        else:
            if values:
                properties[path] = {"sha256": sha256(raw).hexdigest(), "masked_source": source}
    return properties


def export_project_flows(evidence, collection, source_root, output, image, benchmark_root=None, classpath=(),
                         *, value_facts=False, inventory_only=False, source_experiment=None, comparison_baseline=None,
                         include_library=False):
    evidence, collection, source_root, output = (p.resolve() for p in (evidence, collection, source_root, output))
    protected = [collection, source_root, evidence.parent]
    if benchmark_root is not None:
        benchmark_root = benchmark_root.resolve()
        protected.append(benchmark_root)
    if any(output.is_relative_to(path) for path in protected):
        raise ValueError("Write project evidence outside the input directories.")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
        raise ValueError("Use a pinned local Joern image ID of the form sha256:<64 digits>.")
    if (inventory_only or source_experiment is not None) and not value_facts:
        raise ValueError("Source proposals require the typed value evidence used at each file operand.")
    scan, baseline, rows, base_hash = load_baseline(evidence, collection, source_root)
    commit = scan.get("benchmark_commit")
    if commit and benchmark_root is None:
        raise ValueError("Pass --benchmark-root to include helpers from the collection's BenchmarkJava commit.")
    output.mkdir(parents=True, exist_ok=False)
    graph, project = output / "graph", output / "project"
    graph.mkdir()
    metadata = {
        "version": VALUE_PROJECT_VERSION if value_facts else PROJECT_VERSION,
        "state": "IN_PROGRESS", "analysis_id": scan["analysis_id"],
        "project": scan["project"], "collection_hashes": baseline["collection_hashes"],
        "baseline_evidence_sha256": base_hash, "benchmark_commit": commit, "joern_image_id": image,
        "classpath": baseline["classpath"],
        "tool_hashes": {file.name: sha256(file.read_bytes()).hexdigest() for file in (
            Path(__file__), Path(path_cpg.__file__), Path(path_cpg.__file__).with_name("path_slice.sc"),
            PROBE, LOCAL_FLOW, FACTORY_DISPATCH,
        )},
        "scope": "Collected Java files plus pinned benchmark support sources when supplied. Static HTTP-to-file-operand candidates.",
    }
    save_json(output / "manifest.json", metadata)
    try:
        files = stage_snapshot(source_root, scan["source_hashes"], project)
        helpers = stage_helpers(benchmark_root, commit, files, project) if benchmark_root else {}
        files.update(helpers)
        metadata["helper_hashes"] = {name: item["sha256"] for name, item in helpers.items()}
        properties = factory_properties(benchmark_root, commit, files) if benchmark_root and value_facts else {}
        if properties:
            metadata["factory_property_hashes"] = {name: item["sha256"] for name, item in properties.items()}
        jars = stage_classpath(baseline["classpath"], classpath, graph)
        collection_steps = {}
        candidates = [] if inventory_only or source_experiment is not None else None
        errors, indexed = path_cpg.project_sites(files, project, graph, jars, value_facts=value_facts,
                                                 properties=properties, collection_steps=collection_steps,
                                                 source_candidates=candidates, library_candidates=include_library)
        build_sites = path_cpg.path_build_sites(indexed)
        sources = [key for key, sites in indexed.items() if len(sites) == 1 and sites[0]["role"] == "external_input_api"]
        operands = [path_cpg.locate_operands(row, indexed, value_facts=value_facts) for row in rows]
        targets = list(dict.fromkeys(item[0] for linked in operands for item in linked))
        proposals, inventory = {}, None
        if candidates is not None:
            provenance = {key: metadata[key] for key in ("analysis_id", "benchmark_commit",
                          "baseline_evidence_sha256", "joern_image_id", "collection_hashes", "helper_hashes", "classpath")}
            provenance["factory_property_hashes"] = metadata.get("factory_property_hashes", {})
            inventory = path_source_specs.source_inventory(rows, operands, candidates, files, provenance,
                                                           include_library=include_library)
            if inventory_only:
                save_json(output / "source-inventory.json", inventory)
                metadata.update(state="SOURCE_INVENTORY_READY", java_symbol_errors=errors,
                                source_candidate_count=len(inventory["candidates"]))
                return len(inventory["candidates"])
            expected, labels = source_experiment
            if digest(inventory) != digest(expected):
                raise ValueError("Source proposals must match the current typed inventory and source snapshot.")
            proposals = path_source_specs.proposal_endpoints(inventory, labels)
        path_cpg.write_query(graph, jars, sources, targets, proposals=proposals,
                             reuse_snapshot=comparison_baseline is not None)
        archived_flows = None
        if comparison_baseline is not None:
            archived_manifest = json.loads((comparison_baseline / "manifest.json").read_bytes())
            if archived_manifest["tool_hashes"] != metadata["tool_hashes"]:
                raise ValueError("Build A and B with the same analyzer version before comparing source proposals.")
            archived_dir = comparison_baseline / "graph"
            baseline_endpoints = "".join(line for line in (graph / "endpoints.tsv").read_text().splitlines(keepends=True)
                                         if not line.startswith("proposal\t"))
            if baseline_endpoints != (archived_dir / "endpoints.tsv").read_text():
                raise ValueError("The project snapshot no longer matches the baseline Joern endpoints.")
            archived_log = (archived_dir / "joern.log").read_text()
            traces, matched = path_cpg.parse_query(archived_log, sources, targets)
            archived_evidence = (comparison_baseline / "path_evidence.jsonl").read_bytes()
            archived_flows = {}
            for line in archived_evidence.splitlines():
                saved = json.loads(line)
                archived_flows[saved["alert"]["issue_id"]] = saved["project_flow"]
            shutil.copyfile(archived_dir / "snapshot.bin", graph / "snapshot.bin")
            metadata["baseline_project_evidence_sha256"] = sha256(archived_evidence).hexdigest()
            metadata["baseline_cpg_sha256"] = sha256((graph / "snapshot.bin").read_bytes()).hexdigest()
            stdout = run_joern_script(project, graph, image, container_workdir="/tmp") if proposals else ""
        else:
            stdout = run_joern_script(project, graph, image, container_workdir="/tmp")
            traces, matched = path_cpg.parse_query(stdout, sources, targets)
        proposal_traces, matched_proposals = {}, 0
        matched_endpoints = set()
        if proposals:
            proposal_traces, matched_proposals = path_cpg.parse_query(
                stdout, list(proposals), targets, channel="PATH_PROPOSAL", matched_endpoints=matched_endpoints)
        code = {name: file["masked_source"].splitlines() for name, file in (files | properties).items()}
        hashes = {name: file["sha256"] for name, file in (files | properties).items()}
        audit, comparisons = [], []
        with (output / "path_evidence.jsonl").open("x", encoding="utf-8") as stream:
            for row, linked in zip(rows, operands, strict=True):
                options = {"collection_steps": collection_steps, "build_sites": build_sites}
                before = path_cpg.bundle(row, linked, traces, indexed, code, hashes, audit=audit, **options)
                if archived_flows is not None and archived_flows[row["alert"]["issue_id"]] != before:
                    raise ValueError(f"Archived Joern trace does not reproduce the baseline evidence for "
                                     f"{row['alert']['issue_id']}.")
                row["project_flow"] = before
                if inventory is not None:
                    after, extra = before, 0
                    if proposal_traces:
                        combined = path_source_specs.merge_proposals(row, linked, traces, proposal_traces,
                                                                     proposals, inventory)
                        after = path_cpg.bundle(row, linked, combined,
                                               {**indexed, **{key: [item] for key, item in proposals.items()}},
                                               code, hashes, audit=[], **options)
                        extra = path_source_specs.added_paths(before, after)
                        if extra:
                            row["project_flow"] = after
                    comparisons.append({
                        "issue_id": row["alert"]["issue_id"], "sample": Path(row["source"]["path"]).stem,
                        "baseline_paths": sum(len(op["paths"]) for op in before["operations"]),
                        "augmented_paths": sum(len(op["paths"]) for op in row["project_flow"]["operations"]),
                        "added_proposal_paths": extra,
                        "source_checks": path_source_specs.source_checks(
                            inventory["by_alert"][row["alert"]["issue_id"]], proposals, matched_endpoints,
                            (proposal_traces[key] for key, _, _ in linked if key in proposal_traces), row["project_flow"]),
                    })
                stream.write(json.dumps(row, ensure_ascii=False) + "\n")
        if inventory is not None:
            comparison = {
                "version": inventory["version"], "inventory_sha256": digest(inventory),
                "labels_sha256": digest(labels), "source_candidates": len(inventory["candidates"]),
                "proposed_endpoints": len(proposals), "matched_proposed_endpoints": matched_proposals,
                "java_verified_sources": len(proposals),
                "library_origins": dict(Counter(item["library"]["origin"] for item in inventory["candidates"].values()
                                              if "library" in item)),
                "source_status_counts": dict(Counter(check["status"] for case in comparisons
                                                    for check in case["source_checks"])),
                "changed_warnings": sum(case["added_proposal_paths"] > 0 for case in comparisons),
                "newly_covered_warnings": sum(case["baseline_paths"] == 0 and case["augmented_paths"] > 0
                                              for case in comparisons),
                "added_proposal_paths": sum(case["added_proposal_paths"] for case in comparisons),
                "cases": comparisons,
            }
            save_json(output / "source-comparison.json", comparison)
            metadata["source_experiment"] = {key: value for key, value in comparison.items() if key != "cases"}
        if value_facts:
            save_json(graph / "pruned-candidates.json", audit)
            metadata["pruned_cpg_paths"] = len(audit)
        metadata.update(state="COMPLETED", issue_count=len(rows), java_file_count=len(files),
                        java_symbol_errors=errors, typed_http_sites=len(sources), matched_cpg_http_sites=matched,
                        verified_file_operands=len(targets), cpg_artifact="graph/snapshot.bin")
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
        metadata.update(state="FAILED", error=str(error))
        raise
    finally:
        save_json(output / "manifest.json", metadata)
    return len(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--collection", required=True, type=Path)
    parser.add_argument("--source-root", required=True, type=Path)
    parser.add_argument("--benchmark-root", type=Path)
    parser.add_argument("--java-classpath", type=Path, action="append", default=[])
    parser.add_argument("--joern-image-id", required=True)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--value-facts", action="store_true",
                        help="Link bounded Java value evidence and exclude demonstrably conflicting CPG candidates.")
    args = parser.parse_args()
    count = export_project_flows(args.evidence, args.collection, args.source_root, args.out,
                                 args.joern_image_id, args.benchmark_root, args.java_classpath,
                                 value_facts=args.value_facts)
    print(f"PATH_PROJECT_FLOWS_OK: {count} warnings. {args.out / 'path_evidence.jsonl'}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error)) from None
