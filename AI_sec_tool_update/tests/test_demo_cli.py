from argparse import Namespace
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import demo_cli
from common.ollama_review import MODEL, SCHEMA, digest, read, serial
from common.run_io import save_json


def warning(key, rule, project, line=1):
    return {"key": key, "rule": rule, "project": project, "component": f"{project}:Example.java", "line": line}


class DemoCliTests(unittest.TestCase):
    def test_command_planner_defaults_to_role_prompt_and_joern_crosscheck(self):
        args = Namespace(benchmark_root=None, command_joern=True, joern_image=demo_cli.DEFAULT_IMAGE)
        scan = {"analysis_id": "scan", "source_hashes": {}}
        with TemporaryDirectory() as temp:
            root = Path(temp)

            def prepare(rows, directory, *_args, **_kwargs):
                directory.mkdir()
                return demo_cli.command.write_evidence(rows, directory)

            with (patch.object(demo_cli.command, "load_collection", return_value=(scan, {}, {})),
                  patch.object(demo_cli.command, "prepare_evidence", side_effect=prepare),
                  patch.object(demo_cli.command, "prepare_project_flows", return_value={}) as graph,
                  patch.object(demo_cli, "command_review_items", return_value=({}, [])) as requests):
                output = root / "default"
                output.mkdir()
                config, _, system, _, assess, _ = demo_cli.PLANNERS["CWE-78"](args, root, root, output, [], [])
                requests.assert_called_once_with({}, system=demo_cli.command_evidence_ids.VERIFIED_NEGATIVE_PROMPT,
                                                 crosscheck_joern=True)
                self.assertEqual(config["prompt_profile"], demo_cli.COMMAND_DEFAULT_PROFILE)
                self.assertEqual(config["prompt_sha256"], digest(system))
                self.assertEqual(config["evidence_failure_policy"], "unknown")
                graph.assert_called_once()

                requests.reset_mock()
                baseline = root / "baseline"
                baseline.mkdir()
                config, _, system, _, baseline_assess, _ = demo_cli.command_plan(
                    args, root, root, baseline, [], [], profile=demo_cli.COMMAND_BASELINE_PROFILE,
                )
                requests.assert_called_once_with({}, system=demo_cli.COMMAND_PROMPT, crosscheck_joern=False)
                self.assertEqual(config["prompt_sha256"], digest(demo_cli.COMMAND_PROMPT))
                self.assertIs(assess, baseline_assess)

    def test_path_result_resolves_helper_citations_from_project_evidence(self):
        row = {
            "source": {"file_id": "F0", "path": "Example.java"},
            "helpers": [{"file_id": "F1", "lines": ["class Helper {}"]}],
            "project_flow": {
                "files": [{"file_id": "F1", "path": "helpers/Helper.java"}],
                "operations": [{"paths": [{}]}],
            },
        }
        result = {"assessment": {"verdict": "LIKELY_TP", "explanation": "Evidence", "citations": [
            {"file_id": "F0", "line": 1}, {"file_id": "F1", "line": 1},
        ]}}
        record = {"cwe": "CWE-22", "status": "pending"}
        demo_cli.attach_result(record, row, result, Path("case-0001.json"))
        self.assertEqual(record["status"], "reviewed")
        self.assertEqual([ref["file"] for ref in record["citations"]], ["Example.java", "helpers/Helper.java"])
        self.assertEqual(record["joern_displayed_paths"], 1)

    def test_path_planner_rejects_citations_outside_evidence(self):
        warning_ref = {"file_id": "F0", "line": 1}
        missing_ref = {"file_id": "F2", "line": 3}
        row = {"alert": {"start_line": 1, "end_line": 1},
               "source": {"file_id": "F0", "path": "Example.java", "lines": ["class Example {}"]},
               "helpers": []}
        response = {"verdict": "LIKELY_FP", "explanation": "Evidence", "citations": [warning_ref, missing_ref]}
        result = {"ollama_response": {"done": True, "done_reason": "stop", "prompt_eval_count": 12,
                                      "response": serial(response)}}
        args = Namespace(joern_image=demo_cli.DEFAULT_IMAGE, benchmark_root=None)
        with (patch.object(demo_cli.path_base, "export_evidence"),
              patch.object(demo_cli.path_flow, "export_project_flows"),
              patch.object(demo_cli.path_review, "plan", return_value=({}, {}))):
            _, _, _, _, assess, _ = demo_cli.path_plan(args, Path("collection"), Path("source"),
                                                       Path("output"), [], [])
        with self.assertRaisesRegex(ValueError, "Citation outside provided code"):
            assess(result, row)
        self.assertNotIn("assessment", result)

    def test_path_planner_keeps_valid_verdict_when_citation_audit_is_incomplete(self):
        assignment, lookup, operation = ({"file_id": "F0", "line": line} for line in (1, 2, 3))
        value = {"origin": "fixed_value", "supporting_steps": [
            {**assignment, "role": "map_put_for_key"}, {**lookup, "role": "map_get_by_key"},
        ]}
        payload = {"file_operand_evidence": [{"api": operation, "path_operand": operation, "java_value": value}]}
        source = ['paths.put("report", "local.txt");', 'String path = paths.get("report");',
                  "Files.exists(Path.of(path));"]
        row = {"alert": {"start_line": 3, "end_line": 3}, "helpers": [], "source": {"file_id": "F0", "lines": source}}
        response = {"verdict": "LIKELY_FP", "explanation": "Đường dẫn lấy từ giá trị cố định.",
                    "citations": [lookup, operation]}
        result = {"request": {"prompt": serial(payload)},
                  "ollama_response": {"done": True, "done_reason": "stop", "prompt_eval_count": 12,
                                      "response": serial(response)}}
        args = Namespace(joern_image=demo_cli.DEFAULT_IMAGE, benchmark_root=None)
        with (patch.object(demo_cli.path_base, "export_evidence"),
              patch.object(demo_cli.path_flow, "export_project_flows"),
              patch.object(demo_cli.path_review, "plan", return_value=({}, {}))):
            config, _, _, _, assess, _ = demo_cli.PLANNERS["CWE-22"](
                args, Path("collection"), Path("source"), Path("output"), [], [],
            )
        self.assertEqual(demo_cli.path_review.check_citations(payload, response)["status"],
                         "MISSING_DECISIVE_CITATIONS")
        assess(result, row)
        self.assertEqual(result["assessment"], response)
        self.assertNotIn("evidence_failure_policy", config)
        self.assertNotIn("evidence_gap", result)

    def test_saved_path_strict_policy_downgrades_verdict_conflicting_with_fixed_operand(self):
        target = {"file_id": "F0", "line": 2, "api_line": 2, "owner": "java.io.File",
                  "method": "exists", "java_operand_value": {"origin": "fixed_value", "steps": []}}
        project = {"operations": [{"target": target, "paths": []}], "unverified_operand_count": 0}
        row = {"alert": {"start_line": 2, "end_line": 2},
               "source": {"file_id": "F0", "lines": ['File path = new File("local.txt");', "path.exists();"]},
               "helpers": []}
        response = {"verdict": "LIKELY_TP", "explanation": "Ví dụ.",
                    "citations": [{"file_id": "F0", "line": line} for line in (1, 2)]}
        result = {"request": {"prompt": serial({"project_flow": project})},
                  "ollama_response": {"done": True, "done_reason": "stop", "prompt_eval_count": 12,
                                      "response": serial(response)}}
        demo_cli.path_review.assess_response(result, row, enforce_evidence=True)
        self.assertEqual(result["assessment"]["verdict"], "UNKNOWN")
        self.assertEqual(result["assessment"]["citations"], response["citations"])
        self.assertEqual(result["evidence_gap"], "path_verdict_conflicts_with_verified_operands")
        self.assertEqual(demo_cli.path_review.verify_saved_assessment(result, row, enforce_evidence=True), response)

    def test_sql_helper_is_pinned_and_kept_outside_the_scan_snapshot(self):
        raw = b"class Helper {}\n"
        helper = {"path": "src/main/java/example/Helper.java", "kind": "JAVA", "sha256": sha256(raw).hexdigest()}
        bundles = {"alert": {"files": {"F1": helper}}}
        args = Namespace(benchmark_root=Path("benchmark"), benchmark_commit="commit")
        with TemporaryDirectory() as temp, patch.object(demo_cli.sql_base, "Repository") as repo:
            repo.return_value.read.return_value = raw
            root = Path(temp)
            snapshot, collection = root / "source", root / "collection"
            snapshot.mkdir()
            (snapshot / "Example.java").write_text("class Example {}")
            save_json(collection / "manifest.json", {"analysis_id": "live-scan", "source_hashes": {"Example.java": "hash"}})
            save_json(collection / "issues.json", {"issues": []})
            graph_collection, graph_source = demo_cli.sql_graph_input(args, collection, snapshot, root / "sql", bundles)
            manifest = read(graph_collection / "manifest.json")
            self.assertEqual(manifest["analysis_id"], "live-scan")
            self.assertEqual(manifest["pinned_support_hashes"], {helper["path"]: helper["sha256"]})
            self.assertEqual((graph_source / helper["path"]).read_bytes(), raw)
            self.assertEqual((graph_collection / "issues.json").read_bytes(), (collection / "issues.json").read_bytes())
            self.assertFalse((snapshot / helper["path"]).exists())

    def test_collection_keeps_provenance_and_refuses_analysis_changed_during_fetch(self):
        args = Namespace(sonar_url="http://localhost:9000", profile="Java", java_release=17,
                         scan_timeout=600, wait_timeout=300)
        with TemporaryDirectory() as temp, patch.object(demo_cli, "SonarClient") as client, \
                patch.object(demo_cli, "post"), patch.object(demo_cli, "scanner_command", return_value=["scanner"]), \
                patch.object(demo_cli, "run_command") as scanner, redirect_stdout(StringIO()):
            root = Path(temp)
            source = root / "Example.java"
            raw = b"class Example {}"
            source.write_bytes(raw)
            hashes = {source.name: sha256(raw).hexdigest()}
            project = "dedicated-project"
            sonar = client.return_value
            sonar.wait_for_analysis.return_value = {"id": "task-id", "componentKey": project, "analysisId": "analysis"}
            issues = [warning("path", "findsecbugs:PATH_TRAVERSAL_IN", project)]
            sonar.fetch_issues.return_value = issues

            def write_task(_, log, __, ___, **options):
                (log.parent / "report-task.txt").write_text(f"projectKey={project}\nceTaskId=task-id\n")

            scanner.side_effect = write_task
            for after in ("analysis", "another-analysis"):
                sonar.get.side_effect = [
                    {"valid": True}, *[{"profiles": [{"key": "profile-key", "name": "Java"}]}] * 2,
                    {"analyses": [{"key": "analysis"}]}, {"analyses": [{"key": after}]},
                ]
                output = root / after
                manifest = {"project": project, "state": "STARTED", "scan_sources": "."}
                if after == "analysis":
                    self.assertEqual(demo_cli.collect(args, root, hashes, [], root, output, manifest, "token"), issues)
                    self.assertEqual(read(output / "manifest.json")["analysis_id"], "analysis")
                    self.assertEqual(read(output / "manifest.json")["ce_task_id"], "task-id")
                    self.assertEqual(read(output / "issues.json")["issues"][0]["key"], "path")
                else:
                    with self.assertRaisesRegex(ValueError, "thay đổi"):
                        demo_cli.collect(args, root, hashes, [], root, output, manifest, "token")
                    self.assertEqual(read(output / "manifest.json")["state"], "FAILED")
                    self.assertFalse((output / "issues.json").exists())
            self.assertEqual(scanner.call_count, 2)

    def test_three_branches_keep_identity_and_isolate_static_failures(self):
        rule_by_id = {"sql": "findsecbugs:SQL_INJECTION_JDBC", "broken": "findbugs:SQL_INJECTION_JDBC",
                      "path": "findbugs:PATH_TRAVERSAL_IN", "cmd": "findsecbugs:COMMAND_INJECTION",
                      "outside": "java:S1874", "native-path": "java:S2083"}

        def scan(_, snapshot, hashes, jars, classes, path, manifest, token):
            manifest.update(analysis_id="analysis", ce_task_id="task-id", state="COLLECTED")
            issues = [warning(key, rule, manifest["project"]) for key, rule in rule_by_id.items()]
            save_json(path / "manifest.json", manifest)
            save_json(path / "issues.json", {"issues": issues})
            return issues

        def planner(_, collection, snapshot, output, libraries, jars):
            alerts = read(collection / "issues.json")["issues"]
            items = {}
            for item in alerts:
                key = item["key"]
                if key == "broken":
                    raise RuntimeError("Static failure")
                row = {"source": {"file_id": "F0", "path": "Example.java", "sha256": "source"}, "helpers": []}
                items[key] = (row, {"model": MODEL, "system": "system", "format": SCHEMA, "prompt": key})
            return {"model": MODEL}, items, "system", SCHEMA, None, {}

        def fake_review(items, folder, timeout, config, system, schema, assess):
            cases = []
            for index, (key, (_, req)) in enumerate(items.items(), 1):
                cases.append({"issue_id": key, "request_sha256": demo_cli.digest(req)})
                verdict = {"sql": "LIKELY_FP", "path": "UNKNOWN", "cmd": "LIKELY_TP"}[key]
                save_json(folder / f"case-{index:04d}.json", {"issue_id": key, "request": req,
                    "assessment": {"verdict": verdict, "explanation": "Evidence", "citations": [{"file_id": "F0", "line": 1}]}})
            save_json(folder / "manifest.json", {**config, "mode": "ollama", "model_digest": "digest", "cases": cases})

        with TemporaryDirectory() as temp, patch.dict(os.environ, {"SONAR_TOKEN": "token"}), \
                patch.object(demo_cli, "collect", side_effect=scan) as collect, \
                patch.object(demo_cli, "compile_sources"), patch.object(demo_cli, "run_requests", side_effect=fake_review), \
                patch.dict(demo_cli.PLANNERS, {cwe: planner for cwe in demo_cli.CWES}), redirect_stdout(StringIO()):
            root = Path(temp)
            source, output = root / "source", root / "result"
            source.mkdir()
            (source / "Example.java").write_text("class Example {}\n")
            self.assertEqual(demo_cli.main([str(source), "--out", str(output)]), 1)
            collect.assert_called_once()
            report = read(output / "report.json")
            self.assertEqual(report["state"], "PARTIAL")
            self.assertEqual(report["outside_scope"], 2)
            self.assertEqual(report["unreviewed_cwes"], [])
            self.assertEqual(report["by_cwe"]["CWE-89"]["processing_errors"], 1)
            self.assertEqual(report["by_cwe"]["CWE-89"]["verdicts"]["LIKELY_FP"], 1)
            self.assertEqual(report["by_cwe"]["CWE-22"]["evidence_gaps"], 1)
            self.assertEqual(report["by_cwe"]["CWE-78"]["verdicts"]["LIKELY_TP"], 1)
            self.assertEqual([issue["issue_id"] for issue in report["issues"]], list(rule_by_id))
            self.assertNotIn("evidence_failure_policy", read(output / "cwe-22" / "llm" / "manifest.json"))


if __name__ == "__main__":
    unittest.main()
