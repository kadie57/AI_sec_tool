from hashlib import sha256
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

from analyzers.command_injection.run_command_review import (
    CONTEXTUAL_LAYOUT, assess, command_schema, load_collection, plan_requests, prepare_evidence,
)
from common.run_io import save_json


class CommandCitationTest(unittest.TestCase):
    def test_launch_citation_alone_does_not_support_a_decisive_verdict(self):
        warning = {"file_id": "F0", "line": 2}
        supporting = {"file_id": "F0", "line": 1}
        row = {"alert": {"start_line": 2, "end_line": 2}, "helpers": [],
               "source": {"file_id": "F0", "lines": ["String value = input;", "review(value);"]}}
        self.assertEqual(command_schema(row)["properties"]["citations"]["minItems"], 2)

        def result(citations):
            response = {"explanation": "The value is passed to the invocation.",
                        "citations": citations, "verdict": "LIKELY_TP"}
            return {"ollama_response": {"done": True, "done_reason": "stop", "prompt_eval_count": 20,
                                         "response": json.dumps(response)}}

        for citations in ([warning], [warning, warning]):
            with self.subTest(citations=citations), self.assertRaisesRegex(ValueError, "supporting evidence"):
                assess(result(citations), row)
        reviewed = result([warning, supporting])
        assess(reviewed, row)
        self.assertEqual(reviewed["assessment"]["citations"], [warning, supporting])

    def test_single_source_line_does_not_force_duplicate_citations(self):
        row = {"source": {"lines": ["", "class Example {}", " "]}}
        self.assertNotIn("minItems", command_schema(row)["properties"]["citations"])

    def test_environment_verdict_needs_evidence_at_both_ends(self):
        row = {
            "alert": {"start_line": 3, "end_line": 3},
            "source": {"file_id": "F0", "lines": ["read input", "build command", "launch process"]},
            "helpers": [{"file_id": "F1", "lines": ["resource header", "consume environment variable"]}],
            "citation_support": {"input": set(), "fixed": {("F0", 2)},
                                 "environment": {("F0", 1)}, "resource_files": {"F1"},
                                 "resource_consumers": {("F1", 2)}},
        }

        def response(*refs):
            payload = {"explanation": "The child consumes the environment operand.", "verdict": "LIKELY_TP",
                       "citations": [{"file_id": fid, "line": line} for fid, line in (("F0", 3), *refs)]}
            return {"ollama_response": {"done": True, "done_reason": "stop", "prompt_eval_count": 20,
                                         "response": json.dumps(payload)}}

        with self.assertRaisesRegex(ValueError, "traced process operand"):
            assess(response(("F0", 2), ("F1", 1)), row)
        with self.assertRaisesRegex(ValueError, "linked process resource"):
            assess(response(("F0", 1)), row)
        with self.assertRaisesRegex(ValueError, "linked process resource"):
            assess(response(("F0", 1), ("F1", 1)), row)
        valid = response(("F0", 1), ("F1", 2))
        assess(valid, row)
        self.assertEqual(valid["assessment"]["verdict"], "LIKELY_TP")


@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK 17 is required")
class CommandReviewTest(unittest.TestCase):
    def test_context_binds_http_to_the_exact_slot_without_certifying_mutated_vectors(self):
        source = """package javax.servlet;
interface ServletRequest { String getParameter(String name); }
class Example {
    void inspect(ServletRequest request) throws Exception {
        String text = request.getParameter("name");
        String[] args = {"fixture", text};
        Runtime.getRuntime().exec(args);
        String[] changed = {"fixture", request.getParameter("changed")};
        changed[1] = "fixed";
        Runtime.getRuntime().exec(changed);
        var builder = new ProcessBuilder(java.util.List.of("fixture", request.getParameter("other")));
        builder.start();
    }
}
"""
        issues = [{"key": str(line), "rule": "findsecbugs:COMMAND_INJECTION", "component": "test:Example.java",
                   "line": line, "message": "This usage of java/lang/Runtime.exec([Ljava/lang/String;)"}
                  for line in (7, 10)]
        issues.append(dict(issues[0], key="11", line=11,
                           message="This usage of java/lang/ProcessBuilder.<init>(Ljava/util/List;)"))
        with TemporaryDirectory() as directory:
            root = Path(directory)
            collection, sources = root / "collection", root / "sources"
            sources.mkdir()
            (sources / "Example.java").write_text(source, encoding="utf-8")
            save_json(collection / "manifest.json", {"state": "COLLECTED", "analysis_id": "test-id", "project": "test",
                                                     "source_hashes": {"Example.java": sha256(source.encode()).hexdigest()}})
            save_json(collection / "issues.json", {"issues": issues})
            _, rows, _ = load_collection(collection, sources)
            prepare_evidence(rows, root / "evidence", [], value_evidence=True)
        requests = plan_requests(rows, CONTEXTUAL_LAYOUT)
        context = {key: json.loads(request["prompt"])["command_context"] for key, (_, request) in requests.items()}
        self.assertEqual([(path["Sink"]["role"], path["value_origin"]) for path in context["7"]["paths"]],
                         [("executable", "fixed_text"), ("argument", "http_input_in_value")])
        argument = context["7"]["paths"][1]
        self.assertEqual(argument["Source"], [{"file_id": "F0", "line": 5}])
        self.assertIn({"file_id": "F0", "line": 6}, argument["Steps"])
        self.assertEqual((argument["Sink"]["line"], argument["Sink"]["argv_index"]), (7, 1))
        self.assertEqual(context["10"]["status"], "no_verified_value_trace")
        self.assertIn({"file_id": "F0", "line": 9, "role": "array_slot_write"},
                      context["10"]["configuration_step_candidates"])
        self.assertEqual(context["11"]["scope"], "process_builder_configuration")
        self.assertEqual(rows["11"]["java_evidence"]["start_candidates_same_receiver"][0]["line"], 12)
        self.assertNotIn("command_context", json.loads(plan_requests(rows)["7"][1]["prompt"]))

    def test_matches_typed_builder_and_start_candidates_in_the_same_scope(self):
        source = """class Example {
    static class Facade { void exec(String text) {} }
    void inspect() throws Exception {
        var selected = new ProcessBuilder();
        var other = new ProcessBuilder();
        selected.command(java.util.List.of("fixture"));
        java.util.concurrent.Callable<Process> deferred = () -> selected.start();
        other.start();
        selected.start();
        new Facade().exec("fixture");
    }
}
"""
        builder = {"key": "builder", "rule": "findsecbugs:COMMAND_INJECTION", "component": "test:Example.java",
                   "line": 6, "message": "This usage of java/lang/ProcessBuilder.command(Ljava/util/List;)"}
        unrelated = dict(builder, key="facade", line=10,
                         message="This usage of java/lang/Runtime.exec(Ljava/lang/String;)")
        with TemporaryDirectory() as directory:
            root = Path(directory)
            collection, sources = root / "collection", root / "sources"
            sources.mkdir()
            (sources / "Example.java").write_text(source, encoding="utf-8")
            save_json(collection / "manifest.json", {"state": "COLLECTED", "analysis_id": "test-id", "project": "test",
                                                     "source_hashes": {"Example.java": sha256(source.encode()).hexdigest()}})
            save_json(collection / "issues.json", {"issues": [builder, unrelated]})
            _, rows, _ = load_collection(collection, sources)
            prepare_evidence(rows, root / "evidence", [])
        details = rows["builder"]["java_evidence"]
        self.assertEqual(details["anchor_status"], "one_typed_api")
        self.assertEqual(details["anchors"][0]["role"], "builder_list_config")
        self.assertEqual([site["line"] for site in details["start_candidates_same_receiver"]], [9])
        self.assertEqual(rows["facade"]["java_evidence"]["anchor_status"], "unresolved")
        self.assertNotIn("real_vulnerability", plan_requests(rows)["builder"][1]["prompt"])

    def test_context_keeps_operand_roles_helper_returns_and_reaching_definitions(self):
        source = """package javax.servlet;
import java.util.*;
interface ServletRequest { Map<String, String[]> getParameterMap(); }
class Example {
    void inspect(ServletRequest request) throws Exception {
        String input = request.getParameterMap().get("field")[0];
        Runtime.getRuntime().exec(new String[]{"fixture"}, new String[]{input});
        Runtime.getRuntime().exec(new String[]{"fixture"}, new String[]{overwrite(input)});
        var list = new ArrayList<String>();
        list.add("fixture");
        list.add(new support.Fixed().value(input));
        var builder = new ProcessBuilder(list);
        builder.start();
        String prefix = "";
        if (System.getProperty("os.name").equals("Windows")) prefix = "fixture";
        Runtime.getRuntime().exec(prefix + pass(input));
        String[] command = {"fixture"};
        Runtime.getRuntime().exec(command, mayChange(command));
    }
    private String overwrite(String input) {
        var map = new HashMap<String, String>();
        map.put("dynamic", input);
        map.put("fixed", "local");
        String output = map.get("dynamic");
        output = map.get("fixed");
        return output;
    }
    private String pass(String input) { return input; }
    String[] mayChange(String[] values) { values[0] = "other"; return null; }
}
"""
        helper = 'package support;\npublic class Fixed {\n    public String value(String input) { return "safe"; }\n}\n'
        helper_path = "src/main/java/support/Fixed.java"
        support = {helper_path: {"path": helper_path, "sha256": sha256(helper.encode()).hexdigest(),
                                 "lines": helper.splitlines(), "java": True}}
        source_hash = sha256(source.encode()).hexdigest()
        lines = source.splitlines()
        markers = {"environment": "new String[]{input}", "overwritten": "new String[]{overwrite(input)}",
                   "builder": "new ProcessBuilder(list)", "branch": "prefix + pass(input)",
                   "mutable": "exec(command, mayChange(command))"}

        def locate(text):
            return next(n for n, line in enumerate(lines, 1) if text in line)

        rows = {key: {"alert": {"issue_id": key, "start_line": locate(marker), "end_line": locate(marker)},
                      "source": {"file_id": "F0", "path": "Example.java", "sha256": source_hash, "lines": lines},
                      "scanner_api": None} for key, marker in markers.items()}
        with TemporaryDirectory() as directory:
            prepare_evidence(rows, Path(directory) / "evidence", [], value_evidence=True, support=support)

        requests = plan_requests(rows, CONTEXTUAL_LAYOUT)
        contexts = {key: json.loads(req["prompt"])["command_context"] for key, (_, req) in requests.items()}
        env = next(path for path in contexts["environment"]["paths"] if path["Sink"]["role"] == "environment")
        self.assertEqual(env["Sink"]["operand_index"], 1)
        self.assertEqual(env["Source"], [{"file_id": "F0", "line": locate("String input =")}])
        overwritten = next(path for path in contexts["overwritten"]["paths"] if path["Sink"]["role"] == "environment")
        self.assertEqual(overwritten["value_origin"], "fixed_text")
        self.assertIn({"file_id": "F0", "line": locate('output = map.get("fixed")')}, overwritten["Steps"])
        self.assertNotIn({"file_id": "F0", "line": locate('output = map.get("dynamic")')}, overwritten["Steps"])
        builder_arg = next(path for path in contexts["builder"]["paths"] if path["Sink"]["argv_index"] == 1)
        self.assertEqual(builder_arg["value_origin"], "fixed_text")
        self.assertIn({"file_id": "F1", "line": 3}, builder_arg["Steps"])
        branch = [path for path in contexts["branch"]["paths"] if path["value_origin"] == "http_input_in_value"]
        self.assertEqual({path["conditions"][0]["taken"] for path in branch}, {True, False})
        self.assertTrue(all(path["Sink"]["role"] == "command_text" for path in branch))
        self.assertEqual(contexts["mutable"]["status"], "no_verified_value_trace")
