from io import BytesIO
from hashlib import sha256
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep
import unittest
from unittest.mock import Mock, patch

import demo_cli
from common.ollama_review import MODEL, SCHEMA, digest
from common.run_io import save_json
from review_ui.app import create_app
from review_ui import benchmark_labels
from review_ui.web_scan import resolve_build_profile


class WebScanTest(unittest.TestCase):
    def setUp(self):
        workspace = TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.client = create_app(self.root).test_client()
        page = self.client.get("/scans/new").get_data(as_text=True)
        self.csrf = re.search(r'name="csrf" value="([^"]+)"', page)[1]

    def start(self, path="Project/src/main/java/Example.java"):
        return self.client.post("/scans", data={"csrf": self.csrf, "profile": "auto", "sonar_token": "test-token",
                                               "files": (BytesIO(b"class Example {}\n"), path)})

    def wait(self, url):
        deadline = monotonic() + 5
        while monotonic() < deadline:
            state = self.client.get(url + "/progress").get_json()
            if not state["active"]:
                return state["html"]
            sleep(0.02)
        self.fail("The web worker did not finish")

    def test_auto_profile_detects_benchmark_by_layout(self):
        page = self.client.get("/scans/new").get_data(as_text=True)
        self.assertIn('<option value="auto" selected>Tự nhận diện</option>', page)
        profiles = {"java": None, "owasp": None}
        self.assertEqual(resolve_build_profile(self.root, "auto", profiles), "java")
        example = self.root / "src/main/java/org/owasp/benchmark/testcode/BenchmarkTest00204.java"
        example.parent.mkdir(parents=True)
        example.write_text("class BenchmarkTest00204 {}\n")
        self.assertEqual(resolve_build_profile(self.root, "auto", profiles), "owasp")
        self.assertEqual(resolve_build_profile(self.root, "java", profiles), "java")
        with self.assertRaisesRegex(ValueError, "thiếu thư mục BenchmarkJava"):
            resolve_build_profile(self.root, "auto", {"java": None})

    def test_label_counts_include_unknown_and_skip_pending_errors_and_unverified_files(self):
        name = "web-20261202T000000Z-123456789abc"
        directory = self.root / name
        commit = "a" * 40
        prefix = "src/main/java/org/owasp/benchmark/testcode"
        raw = b"class BenchmarkTest {}\n"
        digest = sha256(raw).hexdigest()
        spec = [
            ("CWE-89", "reviewed", "LIKELY_TP", True),
            ("CWE-22", "reviewed", "LIKELY_FP", True),
            ("CWE-78", "reviewed", "UNKNOWN", True),
            ("CWE-89", "pending", "UNKNOWN", True),
            ("CWE-22", "processing_error", "UNKNOWN", True),
            ("CWE-78", "reviewed", "LIKELY_TP", False),
            ("CWE-22", "reviewed", "LIKELY_FP", True),
        ]
        rows, hashes, csv_rows = [], {}, []
        for index, (cwe, status, verdict, pinned) in enumerate(spec, 1):
            sample = f"BenchmarkTest{index:05d}"
            file = f"{prefix}/{sample}.java"
            rows.append({"issue_id": str(index), "file": file, "cwe": cwe, "supported": True, "status": status,
                         "verdict": verdict, "rule": "rule", "line": 1, "message": "Sonar finding"})
            hashes[file] = digest if pinned else "different-snapshot"
            actual = "false" if index == 2 else "true"
            expected_cwe = cwe.removeprefix("CWE-")
            csv_rows.append(f"{sample},category,{actual},{expected_cwe}")
        save_json(directory / "web-run.json", {"version": 1, "source_name": "demo", "profile": "java"})
        save_json(directory / "progress.json", {"phase": "review_done"})
        save_json(directory / "report.json", {
            "scan": {"state": "COLLECTED", "benchmark_commit": commit, "source_hashes": hashes},
            "issues": rows, "by_cwe": {}, "total_findings": len(rows), "outside_scope": 0,
        })

        def blob(repo, version, file):
            self.assertEqual(version, commit)
            return "\n".join(csv_rows).encode() if file.endswith(".csv") else raw

        self.addCleanup(benchmark_labels.expected_labels.cache_clear)
        self.addCleanup(benchmark_labels.source_digest.cache_clear)
        with patch.object(benchmark_labels, "git_blob", side_effect=blob):
            url = f"/scans/{name}"
            for page in (self.client.get(url).get_data(as_text=True), self.client.get(url + "/progress").json["html"]):
                self.assertIn("Khớp nhãn OWASP 2 / 4", page)
                self.assertIn("1 UNKNOWN · 6 cảnh báo có nhãn chuẩn", page)
                self.assertIn("Khớp nhãn 1 / 2", page)

    def test_scan_then_review_only_selected_alerts_and_reload(self):
        warning_rules = {
            "sql": "findsecbugs:SQL_INJECTION_JDBC", "path": "findsecbugs:PATH_TRAVERSAL_IN",
            "path-unselected": "findsecbugs:PATH_TRAVERSAL_IN", "command": "findsecbugs:COMMAND_INJECTION",
            "unsupported": "java:S106",
        }
        called = []

        def collect(_, snapshot, hashes, jars, classes, directory, manifest, token, *, notify):
            self.assertEqual(token, "test-token")
            self.assertTrue((snapshot / "src/main/java/Example.java").is_file())
            notify("sonar_task")
            project = manifest["project"]
            findings = [{"key": key, "rule": rule, "project": project, "message": "Sonar finding",
                         "component": f"{project}:src/main/java/Example.java", "line": 1}
                        for key, rule in warning_rules.items()]
            manifest.update(state="COLLECTED", analysis_id="analysis", ce_task_id="task")
            save_json(directory / "manifest.json", manifest)
            save_json(directory / "issues.json", {"issues": findings})
            return findings

        def plan(_, collection, snapshot, output, libraries, jars):
            findings = json.loads((collection / "issues.json").read_text())["issues"]
            row = {"source": {"file_id": "F0", "path": "src/main/java/Example.java"}, "helpers": []}
            items = {issue["key"]: (row, {"prompt": issue["key"]}) for issue in findings}
            return {"model": MODEL}, items, "test", SCHEMA, None, {}

        def review(items, folder, timeout, config, system, schema, assess, *, on_result, stop_requested):
            config.update(mode="ollama", model_digest="model-digest",
                          cases=[{"issue_id": key, "request_sha256": digest(req)} for key, (_, req) in items.items()])
            save_json(folder / "manifest.json", config)
            for index, (key, (_, req)) in enumerate(items.items(), 1):
                called.append(key)
                result = {"issue_id": key, "request": req, "assessment": {"verdict": "LIKELY_TP",
                          "explanation": "Mã nguồn hỗ trợ kết luận.", "citations": [{"file_id": "F0", "line": 1}]}}
                if key == "sql":
                    result["error"] = "Ollama timed out"
                destination = folder / f"case-{index:04d}.json"
                save_json(destination, result)
                on_result(key, result, destination)

        with patch.object(demo_cli, "collect", side_effect=collect), patch.object(demo_cli, "compile_sources"), \
                patch.object(demo_cli, "run_requests", side_effect=review), \
                patch.dict(demo_cli.PLANNERS, dict.fromkeys(demo_cli.CWES, plan)):
            response = self.start()
            self.assertEqual(response.status_code, 202)
            url = response.get_json()["url"]
            scan = self.wait(url)
            self.assertIn("5 cảnh báo", scan)
            self.assertIn("Chưa thẩm định", scan)
            self.assertIn("CE task", scan)
            self.assertIn("Sonar finding", scan)
            self.assertIn("Chưa có nhãn tham chiếu được xác minh", scan)
            self.assertEqual(called, [])

            for key in ("unsupported", "from-other-run"):
                rejected = self.client.post(url + "/review", data={"csrf": self.csrf, "issue": key})
                self.assertEqual(rejected.status_code, 400)
            response = self.client.post(url + "/review", data={"csrf": self.csrf, "issue": ["command", "path", "sql"]})
            self.assertEqual(response.status_code, 202)
            end = self.wait(url)
            self.assertEqual(called, ["sql", "path", "command"])
            self.assertIn("LIKELY_TP", end)
            self.assertIn("Ollama timed out", end)
            self.assertIn('data-issue="path-unselected" data-status="pending"', end)
            page = self.client.get(url).get_data(as_text=True)
            self.assertIn("src/main/java/Example.java:1", page)
            self.assertIn(url, self.client.get("/?cwe=CWE-22").get_data(as_text=True))
            token_leaks = [p for p in self.root.rglob("*.json") if b"test-token" in p.read_bytes()]
            self.assertFalse(token_leaks)
            name = url.rsplit("/", 1)[1]
            counts = json.loads((self.root / name / "report.json").read_text())["by_cwe"]
            self.assertEqual(counts["CWE-89"]["verdicts"]["UNKNOWN"], 0)
            self.assertEqual(counts["CWE-89"]["processing_errors"], 1)
            self.assertEqual(counts["CWE-22"]["pending"], 1)
            snapshots = self.root / name / "sources"
            filename = snapshots / "src/main/java/Example.java"
            filename.write_text("class Different {}\n")
            self.assertEqual(self.client.post(url + "/review", data={"csrf": self.csrf,
                                                                    "issue": "path-unselected"}).status_code, 202)
            self.assertIn("Snapshot Java khác bản đã quét", self.wait(url))
            self.assertEqual(called, ["sql", "path", "command"])

    def test_stop_review_preserves_results_and_allows_resuming_pending_alerts(self):
        release_response, request_started = Event(), Event()
        sent = []

        def collect(_, snapshot, hashes, jars, classes, directory, manifest, token, *, notify):
            project = manifest["project"]
            findings = [{"key": key, "rule": f"findsecbugs:{rule}", "project": project,
                         "component": f"{project}:src/main/java/Example.java", "line": 1}
                        for key, rule in (("sql-first", "SQL_INJECTION_JDBC"),
                                          ("sql-next", "SQL_INJECTION_JDBC"), ("path", "PATH_TRAVERSAL_IN"))]
            manifest.update(state="COLLECTED", analysis_id="analysis", ce_task_id="task")
            save_json(directory / "manifest.json", manifest)
            save_json(directory / "issues.json", {"issues": findings})
            return findings

        def plan(_, collection, snapshot, output, libraries, jars):
            def assess(result, row):
                result["assessment"] = {"verdict": "LIKELY_FP", "explanation": "Đã thẩm định.", "citations": []}

            findings = json.loads((collection / "issues.json").read_text())["issues"]
            source = {"file_id": "F0", "path": "src/main/java/Example.java", "sha256": "test-digest"}
            items = {issue["key"]: ({"source": source, "helpers": [], "alert": issue},
                                   {"prompt": issue["key"], "system": "test", "format": SCHEMA})
                     for issue in findings}
            return {"model": MODEL}, items, "test", SCHEMA, assess, {}

        def generate(url, *, json, **kwargs):
            sent.append(json["prompt"])
            if len(sent) == 1:
                request_started.set()
                if not release_response.wait(5):
                    raise ValueError("Kiểm thử chưa cho phép hoàn tất phản hồi.")
            return Mock(**{"json.return_value": {}})

        session = Mock()
        session.get.return_value.json.return_value = {"models": [{"name": MODEL, "digest": "test-model"}]}
        session.post.side_effect = generate
        with (patch.object(demo_cli, "collect", side_effect=collect), patch.object(demo_cli, "compile_sources"),
              patch.dict(demo_cli.PLANNERS, dict.fromkeys(demo_cli.CWES, plan)),
              patch("common.ollama_review.requests.Session", return_value=session)):
            url = self.start().get_json()["url"]
            self.assertNotIn("Dừng thẩm định", self.wait(url))
            response = self.client.post(url + "/review", data={"csrf": self.csrf, "issue": ["sql-first", "sql-next", "path"]})
            self.assertEqual(response.status_code, 202)
            try:
                self.assertTrue(request_started.wait(5))
                html = self.client.get(url + "/progress").json["html"]
                self.assertIn("Dừng thẩm định", html)
                review_id = re.search(r'name="review_id" value="([^"]+)"', html)[1]
                stop_url = url + "/review/stop"
                self.assertEqual(self.client.post(stop_url, data={"review_id": review_id}).status_code, 400)
                self.assertEqual(self.client.post(stop_url, data={"csrf": self.csrf, "review_id": "stale"}).status_code, 409)
                self.assertEqual(self.client.post(stop_url, data={"csrf": self.csrf, "review_id": review_id}).status_code, 202)
                self.assertIn("Đang dừng thẩm định", self.client.get(url + "/progress").json["html"])
            finally:
                release_response.set()
            stopped = self.wait(url)
            self.assertIn("Đã dừng thẩm định", stopped)
            self.assertIn('data-issue="sql-first" data-status="reviewed"', stopped)
            self.assertIn('data-issue="sql-next" data-status="pending"', stopped)
            self.assertIn('data-issue="path" data-status="pending"', stopped)
            self.assertEqual(sent, ["sql-first"])
            self.assertEqual(self.client.post(url + "/review", data={"csrf": self.csrf,
                                                                    "issue": ["sql-next", "path"]}).status_code, 202)
            self.assertIn("Đã xử lý các cảnh báo đã chọn", self.wait(url))
            self.assertEqual(sent, ["sql-first", "sql-next", "path"])

    def test_rejects_path_traversal_and_missing_form_token(self):
        self.assertEqual(self.start("Project/../Example.java").status_code, 400)
        self.assertEqual(list(self.root.glob("web-*")), [])
        response = self.client.post("/scans", data={"profile": "java"})
        self.assertEqual(response.status_code, 400)

    def test_failed_scan_reports_stage(self):
        def fail(*args, notify, **kwargs):
            notify("scanner")
            return {"scan_error": "Hãy kiểm tra token"}

        with patch.object(demo_cli, "scan_run", side_effect=fail):
            response = self.start()
            page = self.wait(response.get_json()["url"])
            self.assertIn("Lỗi quét", page)
            self.assertIn("Gửi phân tích lên SonarQube", page)
            self.assertIn("Hãy kiểm tra token", page)


if __name__ == "__main__":
    unittest.main()
