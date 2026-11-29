from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from common.ollama_review import digest
from common.run_io import save_json
from review_ui.run_data import citation_progress, citation_source_name, list_runs, run_info


class ReviewRunDiscoveryTest(unittest.TestCase):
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
            for stage in ("baseline", "iris-contextual"):
                save_json(root / "command" / stage / "llm" / "manifest.json", command)
            (root / "link").symlink_to(root / "command", target_is_directory=True)
            save_json(root / "not-command" / "baseline" / "llm" / "manifest.json", manifest("CWE-89"))
            progress = root / "progress"
            save_json(progress / "manifest.json", manifest("CWE-22", 3, version="path-citation-selection-v2",
                                                           evidence_sha256="snapshot", source_review="runs/path/llm"))
            save_json(progress / "case-0001.json", {"issue_id": "case-1", "request": request,
                                                     "citation_selection": {"required_roles": 3, "cited_roles": 3}})
            save_json(progress / "case-0002.json", {"issue_id": "case-2", "request": request, "error": "mock"})

            runs = {run["name"]: run for run in list_runs(root)}
            self.assertEqual(runs.keys(), {"command/baseline", "command/iris-contextual", "path", "progress"})
            self.assertIsNone(run_info(root, "../command/baseline"))
            self.assertIsNone(run_info(root, "link/baseline"))
            review = runs["progress"]
            self.assertEqual(review["saved"], 2)
            self.assertEqual(citation_progress(review), {"complete": 1, "pending": 1, "error": 1})
            self.assertEqual(citation_source_name(root, review), "path")
