from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from common.ollama_review import digest
from common.run_io import save_json
from review_ui.run_data import citation_progress, citation_source_name, list_runs, load_cases, run_info, totals


class ReviewRunDiscoveryTest(unittest.TestCase):
    def test_juliet_ab_references_and_pending_changes_use_the_right_case_files(self):
        settings = {"mode": "ollama", "analysis_id": "scan", "model_digest": "model", "prompt_sha256": "prompt",
                    "schema_sha256": "schema", "evidence_layout": "operand-first", "options": {"seed": 42}}
        first_request, new_request = {"prompt": "{}"}, {"prompt": '{"new": true}'}

        def item(key, line, request):
            return {"issue_id": key, "source": "source", "request_sha256": digest(request),
                    "alert": {"cwe": "CWE-22", "component": "project:Case.java", "start_line": line}}

        def result(key, request, verdict):
            return {"issue_id": key, "request": request, "assessment": {"verdict": verdict}}

        first, second = item("first", 2, first_request), item("second", 3, first_request)
        changed = item("second", 3, new_request)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = root / "juliet"
            trial = baseline / "B"
            save_json(baseline / "llm/manifest.json", {**settings, "cases": [first, second]})
            save_json(baseline / "llm/case-0001.json", result("first", first_request, "LIKELY_TP"))
            save_json(baseline / "llm/case-0002.json", result("second", first_request, "LIKELY_FP"))
            save_json(baseline / "reference-by-issue.json", {
                "first": {"expected": "LIKELY_TP", "path": "Case.java", "line": 2},
                "second": {"expected": "LIKELY_FP", "path": "Case.java", "line": 3},
            })
            before = {"warnings": 2, "correct": 2, "cases": {"first": {}, "second": {}}}
            save_json(baseline / "summary.json", before)
            cases, summary = load_cases(run_info(root, "juliet"))
            self.assertEqual([case["reference"] for case in cases], [True, False])
            self.assertEqual(totals(cases, summary)["correct"], 2)
            save_json(trial / "comparison.json", {"A": before, "B": before, "new_verdict_calls": []})
            cases, summary = load_cases(run_info(root, "juliet/B"))
            self.assertEqual(totals(cases, summary)["correct"], 2)
            (trial / "comparison.json").unlink()
            save_json(trial / "llm-changed/manifest.json", {**settings, "cases": [changed]})
            run = run_info(root, "juliet/B")
            cases, summary = load_cases(run)
            self.assertEqual([case["status"] for case in cases], ["LIKELY_TP", "pending"])
            self.assertEqual((run["saved"], totals(cases, summary)["reference_count"]), (1, 2))
            save_json(trial / "llm-changed/case-0001.json", result("second", new_request, "LIKELY_TP"))
            save_json(trial / "comparison.json", {"A": before, "B": {"correct": 1}, "new_verdict_calls": ["second"]})
            cases, summary = load_cases(run_info(root, "juliet/B"))
            self.assertEqual([case["outcome"] for case in cases], ["TP", "FP"])
            self.assertEqual(totals(cases, summary)["correct"], 1)

    def test_recognizes_typed_stage_and_citation_progress_without_following_symlinks(self):
        request = {"prompt": "{}"}

        def manifest(cwe, count=1, **fields):
            return {"mode": "ollama", "cases": [
                {"issue_id": f"case-{i}", "alert": {"cwe": cwe}, "request_sha256": digest(request)}
                for i in range(1, count + 1)
            ], **fields}

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            save_json(root / "path" / "llm" / "manifest.json", manifest("CWE-22", evidence_sha256="snapshot"))
            command = manifest("CWE-78")
            for stage in ("baseline", "iris-contextual", "A", "B"):
                save_json(root / "command" / stage / "llm" / "manifest.json", command)
            save_json(root / "preview" / "A" / "dry-run" / "manifest.json", {**command, "mode": "dry-run"})
            (root / "link").symlink_to(root / "command", target_is_directory=True)
            save_json(root / "not-command" / "baseline" / "llm" / "manifest.json", manifest("CWE-89"))
            progress = root / "progress"
            save_json(progress / "manifest.json", manifest("CWE-22", 3, version="path-citation-selection-v2",
                                                           evidence_sha256="snapshot", source_review="runs/path/llm"))
            save_json(progress / "case-0001.json", {"issue_id": "case-1", "request": request,
                                                     "citation_selection": {"required_roles": 3, "cited_roles": 3}})
            save_json(progress / "case-0002.json", {"issue_id": "case-2", "request": request, "error": "mock"})

            runs = {run["name"]: run for run in list_runs(root)}
            self.assertEqual(runs.keys(), {"command/baseline", "command/iris-contextual", "command/A", "command/B",
                                           "path", "progress"})
            self.assertEqual(load_cases(runs["command/A"])[0][0]["status"], "pending")
            self.assertIsNone(run_info(root, "../command/baseline"))
            self.assertIsNone(run_info(root, "link/baseline"))
            review = runs["progress"]
            self.assertEqual(review["saved"], 2)
            self.assertEqual(citation_progress(review), {"complete": 1, "pending": 1, "error": 1})
            self.assertEqual(citation_source_name(root, review), "path")
