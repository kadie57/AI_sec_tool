from hashlib import sha256
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

from analyzers.command_injection.command_evidence_ids import EVIDENCE_VERSION, evidence_schema
from analyzers.command_injection.command_focused_review import plan_focused_reviews
from analyzers.command_injection.command_review_proof import diagnose_unknown, evidence_gaps, explain_gap
from analyzers.command_injection.command_support import bind_child_environment
from analyzers.command_injection.run_command_review import (
    CONTEXTUAL_LAYOUT, assess, command_schema, contextual_evidence, load_collection, plan_requests, prepare_evidence,
    refine_snapshot_callers,
)
from common.run_io import save_json


def reference(line, file_id="F0"):
    return {"file_id": file_id, "line": line}


def command_path(path_id, origin, effect, source=(), steps=(), argument_line=2):
    return {"path_id": path_id, "value_origin": origin, "Source": list(source), "Steps": list(steps),
            "Sink": {"file_id": "F0", "argument_line": argument_line, "effect": effect}}


class CommandCitationTest(unittest.TestCase):
    def row(self, *paths, resources=()):
        return {
            "alert": {"start_line": 3, "end_line": 3},
            "source": {"file_id": "F0", "lines": ["read input", "argument value", "launch process"]},
            "helpers": [{"file_id": "F1", "path": "support.txt",
                         "lines": ["resource header", "consume environment variable"]}],
            "review_context": {"paths": list(paths), "resource_candidates": list(resources)},
            "infer_path_selection": False,
        }

    def response(self, verdict, citations, *paths):
        payload = {"explanation": "Model explanation.", "verdict": verdict,
                   "citations": citations, "path_ids": list(paths)}
        return {"ollama_response": {"done": True, "done_reason": "stop", "prompt_eval_count": 20,
                                     "response": json.dumps(payload)}}

    def test_launch_citation_alone_does_not_support_a_decisive_verdict(self):
        warning, supporting = reference(3), reference(1)
        row = self.row(command_path("P1", "http_input_in_value", "program_selection", source=(supporting,)))
        self.assertEqual(command_schema(row)["properties"]["citations"]["minItems"], 2)
        for citations in ([warning], [warning, warning]):
            with self.subTest(citations=citations), self.assertRaisesRegex(ValueError, "supporting evidence"):
                assess(self.response("LIKELY_TP", citations, "P1"), row)
        reviewed = self.response("LIKELY_TP", [warning, supporting], "P1")
        assess(reviewed, row)
        self.assertEqual(reviewed["assessment"]["verdict"], "LIKELY_TP")
        self.assertEqual(reviewed["assessment"]["citations"], [warning, supporting])
        bound = self.response("LIKELY_TP", [supporting], "P1")
        assess(bound, row)
        self.assertEqual(bound["assessment"]["citations"], [warning, supporting])
        self.assertEqual(bound["warning_citation_added"], {"origin": "sonarqube_alert", "reference": warning})
        self.assertEqual(json.loads(bound["ollama_response"]["response"])["citations"], [supporting])

    def test_single_source_line_does_not_force_duplicate_citations(self):
        row = {"source": {"lines": ["", "class Example {}", " "]}}
        self.assertNotIn("minItems", command_schema(row)["properties"]["citations"])

    def test_environment_verdict_needs_evidence_at_both_ends(self):
        row = self.row(command_path("P1", "http_input_in_value", "environment",
                                    source=(reference(1),), steps=(reference(2),)),
                       resources=({"consumer_candidates": [reference(2, "F1")]},))
        warning = reference(3)
        for citations, expected in (
            ([warning, reference(1), reference(2, "F1")], "missing_environment_assignment_citation"),
            ([warning, reference(2), reference(1, "F1")], "missing_environment_consumer_citation"),
        ):
            with self.subTest(expected=expected):
                unchecked = self.response("LIKELY_TP", citations, "P1")
                assess(unchecked, row)
                self.assertEqual(unchecked["assessment"]["verdict"], "UNKNOWN")
                self.assertEqual(unchecked["evidence_validation"]["reason"], expected)
                self.assertEqual(unchecked["model_verdict"], "LIKELY_TP")
        valid = self.response("LIKELY_TP", [warning, reference(2), reference(2, "F1")], "P1")
        assess(valid, row)
        self.assertEqual(valid["assessment"]["verdict"], "LIKELY_TP")

    def test_verdict_checks_alternatives_and_the_selected_operand(self):
        source, shared, warning = reference(1), reference(2), reference(3)
        constant = command_path("P1", "fixed_text", "interpreter_text", steps=(shared,))
        tainted = command_path("P2", "http_input_in_value", "interpreter_text", source=(source,), steps=(shared,))
        wrong_polarity = self.response("LIKELY_FP", [warning, shared], "P1")
        assess(wrong_polarity, self.row(constant, tainted))
        self.assertEqual(wrong_polarity["assessment"]["verdict"], "UNKNOWN")
        self.assertEqual(wrong_polarity["evidence_validation"]["status"], "conflicted")
        self.assertEqual(wrong_polarity["evidence_validation"]["path_ids"], ["P2"])
        live_conflict = self.response("LIKELY_FP", [warning, shared], "P1")
        assess(live_conflict, self.row(constant, tainted), enforce_evidence=True)
        self.assertEqual(live_conflict["assessment"]["verdict"], "UNKNOWN")
        self.assertNotIn("review_flag", live_conflict["evidence_validation"])

        wrong_path = self.response("LIKELY_TP", [warning, shared], "P1")
        assess(wrong_path, self.row(constant, tainted))
        self.assertEqual(wrong_path["evidence_validation"]["reason"], "missing_matching_input_path_citation")
        no_path = self.response("LIKELY_TP", [warning, shared], "P1")
        assess(no_path, self.row(constant))
        self.assertEqual(no_path["assessment"]["verdict"], "UNKNOWN")
        self.assertEqual(no_path["evidence_validation"]["reason"], "positive_without_confirmed_input_path")

        bounded = self.row(constant)
        bounded["review_context"]["omitted_value_paths"] = 1
        verdict = self.response("LIKELY_FP", [warning, shared], "P1")
        assess(verdict, bounded)
        self.assertEqual(verdict["evidence_validation"]["reason"], "negative_proof_incomplete")

    def test_data_argument_does_not_prove_process_control(self):
        source = reference(1)
        row = self.row(command_path("P1", "http_input_in_value", "argument", source=(source,)))
        result = self.response("LIKELY_TP", [reference(3), source], "P1")
        assess(result, row)
        self.assertEqual(result["assessment"]["verdict"], "UNKNOWN")
        self.assertEqual(result["evidence_validation"]["reason"], "input_effect_on_execution_unverified")
        invalid = self.response("LIKELY_TP", [reference(3), source], "P2")
        assess(invalid, row)
        self.assertEqual(invalid["assessment"]["verdict"], "UNKNOWN")
        self.assertEqual(invalid["evidence_validation"]["reason"], "invalid_path_selection")

    def test_missing_path_ids_are_restored_only_for_equivalent_operands(self):
        warning, fixed = reference(3), reference(2)
        first = command_path("P1", "fixed_text", "command_text", steps=(fixed,))
        other_branch = command_path("P2", "fixed_text", "command_text", steps=(fixed,))
        result = self.response("LIKELY_FP", [warning, fixed])
        assess(result, self.row(first, other_branch))
        self.assertEqual(result["assessment"]["verdict"], "LIKELY_FP")
        self.assertEqual(result["evidence_validation"]["selection"], "restored_from_citations")
        self.assertEqual(result["evidence_validation"]["path_ids"], ["P1", "P2"])

        other_branch["Sink"]["operand_index"] = 1
        result = self.response("LIKELY_FP", [warning, fixed])
        assess(result, self.row(first, other_branch))
        self.assertEqual(result["assessment"]["verdict"], "UNKNOWN")
        self.assertEqual(result["evidence_validation"]["reason"], "ambiguous_path_selection")

    def test_shared_step_cannot_restore_positive_path_selection(self):
        source, shared, warning = reference(1), reference(2), reference(3)
        fixed = command_path("P1", "fixed_text", "program_selection", steps=(shared,))
        variable = command_path("P2", "http_input_in_value", "program_selection", source=(source,), steps=(shared,))
        row = self.row(fixed, variable)
        missing = self.response("LIKELY_TP", [warning, shared])
        assess(missing, row)
        self.assertEqual(missing["evidence_validation"]["reason"], "missing_matching_input_path_citation")
        unique = self.response("LIKELY_TP", [warning, shared, source])
        assess(unique, row)
        self.assertEqual(unique["assessment"]["verdict"], "LIKELY_TP")
        self.assertEqual(unique["evidence_validation"]["path_ids"], ["P2"])

    def test_focused_review_restricts_selection_to_the_interpreter_operand(self):
        source, argument, warning = reference(1), reference(2), reference(3)
        ordinary = command_path("P1", "http_input_in_value", "argument", source=(source,))
        interpreter = command_path("P2", "http_input_in_value", "interpreter_text",
                                   source=(source,), steps=(argument,))
        interpreter["Sink"]["line"] = 3
        row = self.row(ordinary, interpreter)
        row["source"]["path"] = "Example.java"
        selected, plan = plan_focused_reviews({"issue": (row, {})},
                                              {"issue": {"assessment": {"verdict": "UNKNOWN"}}}, command_schema)
        focused, request = selected["issue"]
        self.assertEqual(plan[0]["path_ids"], ["P2"])
        self.assertEqual([path["path_id"] for path in json.loads(request["prompt"])["paths"]], ["P2"])

        for paths, citations, reason in (
            (("P1",), [warning, source, argument], "invalid_path_selection"),
            (("P2",), [warning, source], "missing_execution_operand_citation"),
            (("P2",), [warning, source, argument], "execution_operand_supported"),
        ):
            with self.subTest(reason=reason):
                result = self.response("LIKELY_TP", citations, *paths)
                assess(result, focused)
                self.assertEqual(result["evidence_validation"]["reason"], reason)

    def plan_evidence_ids(self, row):
        row["source"]["path"] = "Example.java"
        selected, _ = plan_focused_reviews({"issue": (row, {})},
                                          {"issue": {"assessment": {"verdict": "UNKNOWN"}}},
                                          evidence_schema, use_evidence_ids=True)
        return selected["issue"]

    def evidence_response(self, verdict, ids):
        payload = {"explanation": "Model explanation.", "verdict": verdict, "evidence_ids": ids}
        return {"ollama_response": {"done": True, "done_reason": "stop", "prompt_eval_count": 20,
                                     "response": json.dumps(payload)}}

    def test_evidence_ids_bind_environment_assignment_and_child_use(self):
        path = command_path("P1", "http_input_in_value", "environment",
                            source=(reference(1),), steps=(reference(2),))
        path["Sink"]["line"] = 3
        resource = {"reference": reference(1, "F1"), "resource_file_id": "F1",
                    "consumer_candidates": [reference(2, "F1")]}
        row, request = self.plan_evidence_ids(self.row(path, resources=(resource,)))
        prompt = json.loads(request["prompt"])
        self.assertEqual(request["format"]["properties"]["evidence_ids"]["items"]["enum"], ["E1"])
        self.assertEqual(prompt["evidence"]["E1"]["references"]["environment_assignment"], [reference(2)])
        self.assertEqual(prompt["evidence"]["E1"]["references"]["child_use"], [reference(2, "F1")])

        result = self.evidence_response("LIKELY_TP", ["E1"])
        assess(result, row)
        self.assertEqual(result["assessment"]["verdict"], "LIKELY_TP")
        self.assertIn(reference(2, "F1"), result["assessment"]["citations"])
        self.assertEqual(result["evidence_selection"], {"evidence_ids": ["E1"], "path_ids": ["P1"]})
        self.assertEqual(result["evidence_validation"]["selection"], "model_supplied_evidence_ids")

        for ids, verdict, reason in (
            (["E2"], "LIKELY_TP", "invalid_evidence_selection"),
            (["E1", "E1"], "LIKELY_TP", "invalid_evidence_selection"),
            ([], "LIKELY_TP", "missing_evidence_selection"),
            (["E1"], "LIKELY_FP", "input_path_reaches_execution_operand"),
            ([], "UNKNOWN", "model_abstained"),
        ):
            with self.subTest(ids=ids, verdict=verdict):
                result = self.evidence_response(verdict, ids)
                assess(result, row)
                self.assertEqual(result["assessment"]["verdict"], "UNKNOWN")
                self.assertEqual(result["evidence_validation"]["reason"], reason)

    def test_pinned_child_requires_the_same_environment_name_and_an_execution_effect(self):
        lookup, warning = reference(1, "F1"), reference(3)
        resource = {"resource_file_id": "F1", "reference": lookup, "consumer_candidates": [reference(2, "F1")]}
        path = command_path("P1", "http_input_in_value", "environment", source=(reference(1),), steps=(reference(2),))
        path["Sink"]["line"] = 3
        row = self.row(path, resources=(resource,))
        row["review_context"]["environment_analysis"] = "pinned_child_v1"
        helper = row["helpers"][0]
        helper.update(path="child.sh", lines=["#!/bin/sh", "$TARGET"])
        for name, program_ids, line, effect in (
            ("OTHER", {"F1"}, "$TARGET", None),
            ("TARGET", {"F2"}, "$TARGET", None),
            ("TARGET", {"F1"}, 'echo "$TARGET"', "data_only"),
            ("TARGET", {"F1"}, "$TARGET", "program_selection"),
        ):
            with self.subTest(name=name, program_ids=program_ids, line=line):
                helper["lines"][1] = line
                uses = bind_child_environment(name, program_ids, [resource], {"F1": helper})
                self.assertEqual([use["effect"] for use in uses], [effect] if effect else [])
                path.update(environment_control={"fixed_name": name}, child_environment_uses=uses)
                result = self.response("LIKELY_TP", [warning, reference(2), reference(2, "F1")], "P1")
                assess(result, row)
                expected = "LIKELY_TP" if effect == "program_selection" else "UNKNOWN"
                self.assertEqual(result["assessment"]["verdict"], expected)
        focused, _ = self.plan_evidence_ids(row)
        abstained = self.evidence_response("UNKNOWN", ["E1"])
        assess(abstained, focused)
        self.assertEqual(abstained["assessment"]["verdict"], "UNKNOWN")
        self.assertEqual(abstained["evidence_validation"]["review_flag"]["reason"],
                         "abstained_on_verified_child_execution")
        live_abstained = self.evidence_response("UNKNOWN", ["E1"])
        assess(live_abstained, focused, enforce_evidence=True)
        self.assertEqual(live_abstained["assessment"]["verdict"], "UNKNOWN")
        self.assertNotIn("review_flag", live_abstained["evidence_validation"])

    def test_fixed_evidence_exposes_the_branch_and_helper_return_and_preserves_unknown(self):
        path = command_path("P1", "fixed_text", "interpreter_text",
                            steps=(reference(1), reference(2), reference(2, "F1")), argument_line=3)
        path["Sink"]["line"] = 3
        row = self.row(path)
        row["source"]["lines"] = ["int n = 1;", 'if (n == 1) value = "fixed";', "launch process"]
        row["helpers"][0]["lines"][1] = 'return "fixed";'
        row, request = self.plan_evidence_ids(row)
        data = json.loads(request["prompt"])
        self.assertEqual(next(iter(data)), "static_analysis")
        self.assertEqual(data["static_analysis"]["operand_origins"], {"interpreter_text": ["fixed_text"]})
        proof = data["evidence"]["E1"]
        self.assertEqual(proof["references"]["branch_condition"], [reference(2)])
        self.assertEqual(proof["references"]["literal_return"], [reference(2, "F1")])
        self.assertIn('F1:2 return "fixed";', proof["static_steps"])
        for verdict, expected in (("LIKELY_TP", "UNKNOWN"), ("LIKELY_FP", "LIKELY_FP"), ("UNKNOWN", "UNKNOWN")):
            with self.subTest(verdict=verdict):
                result = self.evidence_response(verdict, ["E1"])
                assess(result, row)
                self.assertEqual(result["assessment"]["verdict"], expected)

    def test_proof_includes_both_builder_configuration_and_launch(self):
        path = command_path("P1", "http_input_in_value", "interpreter_text", source=(reference(1),),
                            steps=(reference(2),))
        path["Sink"].update(line=3, role="argument")
        row = self.row(path)
        row["source"].update(path="Example.java", lines=["read input", "args.add(text);",
                                                         "pb.command(args);", "pb.start();"])
        row["review_context"].update(scope="process_builder_configuration",
                                     execution={**reference(4), "relation": "adjacent_start_same_receiver"})
        selected, _ = plan_focused_reviews({"issue": (row, {})}, {"issue": {"assessment": {"verdict": "UNKNOWN"}}},
                                          evidence_schema, use_evidence_ids=True, evidence_version=EVIDENCE_VERSION)
        focused, request = selected["issue"]
        card = json.loads(request["prompt"])["evidence"]["E1"]["references"]
        self.assertEqual(card["configuration"], [reference(3)])
        self.assertEqual(card["process_start"], [reference(4)])
        result = self.evidence_response("LIKELY_TP", ["E1"])
        assess(result, focused)
        self.assertTrue(result["citation_audit"]["complete"])
        self.assertTrue({3, 4} <= {ref["line"] for ref in result["assessment"]["citations"]})
        self.assertIn("Cấu hình tại F0:3", result["assessment"]["explanation"])
        self.assertIn("bắt đầu ở F0:4", result["assessment"]["explanation"])

    def test_fixed_proof_cites_reaching_read_and_keeps_the_joined_operand(self):
        path = command_path("P1", "fixed_text", "command_text", steps=(reference(1), reference(2), reference(3)),
                            argument_line=3)
        path["Sink"].update(line=3, role="command_text")
        row = self.row(path)
        row["source"].update(path="Example.java", lines=['values.put("key", "fixed");',
                                                         'String bar = values.get("key");',
                                                         "runtime.exec(cmd + bar);"])
        selected, _ = plan_focused_reviews({"issue": (row, {})}, {"issue": {"assessment": {"verdict": "UNKNOWN"}}},
                                          evidence_schema, use_evidence_ids=True, evidence_version=EVIDENCE_VERSION)
        focused, _ = selected["issue"]
        result = self.evidence_response("LIKELY_FP", ["E1"])
        assess(result, focused)
        self.assertTrue(result["citation_audit"]["complete"])
        self.assertIn(reference(2), result["assessment"]["citations"])
        self.assertIn("cmd + bar", result["assessment"]["explanation"])
        abstained = self.evidence_response("UNKNOWN", ["E1"])
        assess(abstained, focused)
        self.assertEqual(abstained["assessment"]["verdict"], "UNKNOWN")
        self.assertIn("P1", abstained["assessment"]["explanation"])
        self.assertIn("F0:3", abstained["assessment"]["explanation"])


    def test_fp_verdict_conflict_uses_verified_path_instead_of_unrelated_gap(self):
        proof = command_path("P1", "http_input_in_value", "interpreter_text", [reference(1)], [reference(2)])
        proof["Sink"].update(role="argument", line=3)
        unresolved = command_path("P2", "unresolved", "argument")
        unresolved["Sink"]["role"] = "argument"
        row = self.row(proof, unresolved)
        row["source"]["lines"].extend(["start process", "transfer input"])
        row["evidence_cards"] = {"E1": {"path_id": "P1", "operand": "interpreter_text",
                                        "references": {"operand": [reference(2)], "configuration": [reference(3)],
                                                       "process_start": [reference(4)],
                                                       "value_transfer": [reference(5)]}}}
        result = {"assessment": {"verdict": "UNKNOWN"}, "evidence_selection": {"evidence_ids": ["E1"]},
                  "evidence_validation": {"reason": "input_path_reaches_execution_operand", "path_ids": ["P1"]}}
        diagnosis = diagnose_unknown(row, result)
        self.assertEqual(diagnosis["status"], "model_conflicts_with_verified_path")
        self.assertEqual(diagnosis["gaps"], [])
        self.assertIn("Qwen chọn LIKELY_FP", diagnosis["explanation"])
        for line in range(1, 6):
            self.assertIn(f"F0:{line}", diagnosis["explanation"])

    def test_environment_gap_names_child_read_without_binding_the_envp_entry(self):
        child_path = "src/main/resources/fixture.sh"
        helpers = [{"file_id": "F1", "path": "Loader.java", "lines": ["lookup fixture"]},
                   {"file_id": "F2", "path": child_path, "lines": ["#!/bin/sh", 'echo "$OUTPUT"']}]
        value = {"argument_line": 2, "role": "environment", "effect": "environment", "operand_index": 1,
                 "environment_index": 0, "argv_index": None, "origin": "http_input_in_value",
                 "source_lines": [1], "step_lines": [1, 2], "environment_gap": "environment_entry_name_unverified",
                 "child_program_candidates": [child_path]}
        context = contextual_evidence({"anchors": [{"role": "runtime_vector_exec", "line": 3, "command_values": [value]}],
                                       "environment_analysis": "pinned_child_v1"}, helpers,
                                      [("Loader.java", 1, child_path)])
        row = self.row()
        row.update(review_context=context, helpers=helpers)
        gap, = evidence_gaps(row)
        self.assertEqual(gap["reason"], "environment_entry_name_unverified")
        self.assertNotIn("child_environment_uses", context["paths"][0])
        self.assertIn("OUTPUT tại F2:2", explain_gap(gap))


@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK 17 is required")
class CommandReviewTest(unittest.TestCase):
    def test_snapshot_caller_proof_requires_the_typed_call_and_cites_both_files(self):
        sink = '''package javax.servlet.http;
class Target {
    void inspect(String text) throws Exception {
        Runtime.getRuntime().exec("C:\\\\Windows\\\\System32\\\\cmd.exe /c echo " + text);
    }
}
'''
        caller = '''package javax.servlet.http;
interface HttpServletRequest { String getParameter(String name); }
class Caller {
    void run(HttpServletRequest request) throws Exception {
        String text = request.getParameter("fixture");
        new Target().inspect(text);
    }
}
'''
        source = {"file_id": "F0", "path": "Target.java", "lines": sink.splitlines(),
                  "sha256": sha256(sink.encode()).hexdigest()}
        rows = {"issue": {"alert": {"issue_id": "issue", "start_line": 4, "end_line": 4},
                          "scanner_api": None, "source": source}}
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Caller.java").write_text(caller, encoding="utf-8")
            hashes = {"Caller.java": sha256(caller.encode()).hexdigest()}
            prepare_evidence(rows, root / "initial", [], value_evidence=True)
            for line in (7, 6):
                row = rows["issue"]
                row["joern"] = {"status": "queried", "operands": [{"candidates": [{"nodes": [
                    {"path": "Caller.java", "line": line, "node_type": "Identifier"},
                    {"path": "Target.java", "line": 3, "node_type": "MethodParameterIn"},
                ]}]}]}
                checked = refine_snapshot_callers(rows, root, hashes, root / f"check-{line}", [], {})
                self.assertEqual(checked["warnings_with_verified_input"], int(line == 6))
        row = rows["issue"]
        context = contextual_evidence(row["java_evidence"], row["helpers"])
        self.assertTrue(any(path["value_origin"] == "unresolved" for path in context["paths"]))
        verified, = [path for path in context["paths"] if path["Sink"]["effect"] == "interpreter_text"]
        self.assertEqual(verified["Source"], [reference(5, "F1")])
        self.assertEqual(verified["caller_transfer"], [
            {**reference(6, "F1"), "kind": "caller_call"}, {**reference(3), "kind": "callee_parameter"},
        ])

    def test_first_matching_query_token_keeps_direct_request_provenance(self):
        body = '''package javax.servlet.http;
import java.util.StringTokenizer;
interface HttpServletRequest { String getQueryString(); }
class Example {
    void run(HttpServletRequest request) throws Exception {
        String text = "fixed";
        var tokens = new StringTokenizer(QUERY, "&");
        while (tokens.hasMoreTokens()) {
            String token = tokens.nextToken();
            if (token.startsWith("key=")) {
                text = token.substring(4);
                break;
            }
        }
        Runtime.getRuntime().exec("C:\\\\Windows\\\\System32\\\\cmd.exe /c echo " + text);
    }
}
'''
        with TemporaryDirectory() as tmp:
            for index, query in enumerate(('"key=fixed&" + request.getQueryString()', "request.getQueryString()")):
                code = body.replace("QUERY", query)
                source = {"file_id": "F0", "path": "Example.java", "lines": code.splitlines(),
                          "sha256": sha256(code.encode()).hexdigest()}
                row = {"alert": {"issue_id": "issue", "start_line": 15, "end_line": 15},
                       "source": source, "scanner_api": None}
                prepare_evidence({"issue": row}, Path(tmp) / f"evidence-{index}", [], value_evidence=True)
                paths = contextual_evidence(row["java_evidence"])["paths"]
                verified = [path for path in paths if path["Sink"]["effect"] == "interpreter_text"]
                self.assertEqual(len(verified), index)
                if verified:
                    self.assertEqual(verified[0]["Source"], [reference(7)])

    def test_cookie_lookup_preserves_input_and_default_through_helper_to_builder_slot(self):
        body = """package javax.servlet.http;
import java.net.URLDecoder;
class Cookie {
    String getName() { return null; }
    String getValue() { return null; }
}
interface HttpServletRequest { Cookie[] getCookies(); }
class Example {
    void inspect(HttpServletRequest request) throws Exception {
        Cookie[] cookies = request.getCookies();
        String text = "default";
        if (cookies != null) {
            for (Cookie cookie : cookies) {
                if (cookie.getName().equals("fixture")) {
                    text = URLDecoder.decode(cookie.getValue(), "UTF-8");
                    break;
                }
            }
        }
        String value = choose(text);
        String[] args = {"sh", "-c", "echo " + value};
        ProcessBuilder builder = new ProcessBuilder(args);
        builder.start();
    }
    private static String choose(String text) {
        int offset = 106;
        return (7 * 42) - offset > 200 ? "fixed" : text;
    }
}
"""
        source = {"file_id": "F0", "path": "Example.java", "sha256": sha256(body.encode()).hexdigest(),
                  "lines": body.splitlines()}
        row = {"alert": {"issue_id": "case", "start_line": 22, "end_line": 22},
               "scanner_api": None, "source": source}
        with TemporaryDirectory() as work:
            prepare_evidence({"case": row}, Path(work) / "evidence", [], value_evidence=True)
        java = row["java_evidence"]
        self.assertEqual([read["method"] for read in java["http_reads_in_scope"]], ["getCookies"])
        anchor, = java["anchors"]
        text_values = [value for value in anchor["command_values"] if value["argv_index"] == 2]
        self.assertEqual({value["origin"] for value in text_values}, {"fixed_text", "http_input_in_value"})
        incoming, = [value for value in text_values if value["origin"] == "http_input_in_value"]
        self.assertEqual(incoming["source_lines"], [10])
        self.assertEqual(incoming["argument_line"], 21)
        self.assertEqual(incoming["effect"], "interpreter_text")
        self.assertTrue({14, 15, 26, 27} <= set(incoming["step_lines"]))
        self.assertEqual(contextual_evidence(java)["execution"]["line"], 23)

    def test_effective_builder_command_stops_at_replacement_or_mutation(self):
        body = """class Example {
    void inspect() throws Exception {
        String[] first = {"first"};
        String[] second = {"second"};
        ProcessBuilder builder = new ProcessBuilder(first);
        builder.command(second);
        int marker = 1;
        builder.start();
        var list = new java.util.ArrayList<String>();
        list.add("fixed");
        ProcessBuilder mutable = new ProcessBuilder(list);
        list.add("changed");
        mutable.start();
    }
}
"""
        source = {"file_id": "F0", "path": "Example.java", "sha256": sha256(body.encode()).hexdigest(),
                  "lines": body.splitlines()}
        rows = {str(line): {"alert": {"issue_id": str(line), "start_line": line, "end_line": line},
                            "scanner_api": None, "source": source} for line in (5, 6, 11)}
        with TemporaryDirectory() as work:
            prepare_evidence(rows, Path(work) / "evidence", [], value_evidence=True)
        planned = plan_requests(rows, CONTEXTUAL_LAYOUT)
        context = {key: row["review_context"] for key, (row, _) in planned.items()}
        self.assertEqual(context["5"]["launch_blocker"]["reason"], "configuration_replaced")
        self.assertNotIn("execution", context["5"])
        self.assertEqual(context["6"]["execution"], {**reference(8), "relation": "unchanged_command_same_receiver"})
        self.assertEqual(context["11"]["launch_blocker"]["reason"], "intervening_effect_unverified")
        self.assertNotIn("execution", context["11"])

    def test_decoded_header_and_mixed_helper_returns_keep_separate_value_proofs(self):
        body = """package javax.servlet.http;
import java.io.File;
import java.net.URLDecoder;
interface HttpServletRequest {
    java.util.Enumeration<String> getHeaders(String name);
    java.util.Map<String, String[]> getParameterMap();
}
class Example {
    void inspect(HttpServletRequest request) throws Exception {
        String script = new File(Example.class.getClassLoader().getResource("fixture.sh").toURI().getPath()).getAbsolutePath();
        var headers = request.getHeaders("sample");
        if (headers != null && headers.hasMoreElements()) {
            String decoded = URLDecoder.decode(headers.nextElement(), "UTF-8");
            Runtime.getRuntime().exec(new String[]{script}, new String[]{decoded});
        }
        String[] items = request.getParameterMap().get("sample");
        String bar = choose(items[0]);
        String cmd = "";
        Runtime.getRuntime().exec(cmd + bar);
    }

    private static String choose(String value) {
        if (value == null) return "fixed";
        return value;
    }
}
"""
        name = "src/main/resources/fixture.sh"
        script = '#!/bin/sh\necho "$OUTPUT"\n'
        support = {name: {"path": name, "sha256": sha256(script.encode()).hexdigest(),
                          "lines": script.splitlines(), "java": False}}
        source = {"file_id": "F0", "path": "Example.java", "sha256": sha256(body.encode()).hexdigest(),
                  "lines": body.splitlines()}
        rows = {str(line): {"alert": {"issue_id": str(line), "start_line": line, "end_line": line},
                            "scanner_api": None, "source": source} for line in (14, 19)}
        with TemporaryDirectory() as work:
            prepare_evidence(rows, Path(work) / "evidence", [], value_evidence=True, support=support)
        environment, = [item for item in rows["14"]["java_evidence"]["anchors"][0]["command_values"]
                         if item["role"] == "environment"]
        self.assertEqual(environment["environment_control"], "*")
        self.assertEqual(environment["environment_transformations"], [{"kind": "url_decode", "path": "F0", "line": 13}])
        command = rows["19"]["java_evidence"]["anchors"][0]["command_values"]
        self.assertEqual({value["origin"] for value in command}, {"fixed_text", "http_input_in_value"})
        tainted = [value for value in command if value["origin"] == "http_input_in_value"]
        self.assertEqual({branch["taken"] for value in tainted for branch in value["conditions"]
                          if branch["line"] == 12}, {True, False})
        for value in tainted:
            self.assertEqual(value["effect"], "program_selection")
            self.assertEqual(value["source_lines"], [16])
            self.assertTrue({17, 23, 24} <= set(value["step_lines"]))

    def test_string_exec_only_binds_a_verified_single_token_resource_path(self):
        body = """package javax.servlet;
import java.io.File;
interface ServletRequest { String getParameter(String key); }
class Example {
    void inspect(ServletRequest request) throws Exception {
        String script = new File(Example.class.getClassLoader().getResource("fixture.sh").toURI().getPath()).getAbsolutePath();
        String value = request.getParameter("sample");
        Runtime.getRuntime().exec(script, new String[]{value});
        Runtime.getRuntime().exec(new String[]{script}, new String[]{value});
    }
}
"""
        name = "src/main/resources/fixture.sh"
        lines = ["#!/bin/sh", 'echo "$OUTPUT"']
        source = {"file_id": "F0", "path": "Example.java", "sha256": sha256(body.encode()).hexdigest(),
                  "lines": body.splitlines()}
        for directory_name, expected in (("classpath", True), ("class path", False)):
            with self.subTest(directory_name=directory_name), TemporaryDirectory() as work:
                root = Path(work)
                script_path = root / directory_name / "fixture.sh"
                support = {name: {"path": name, "sha256": sha256("\n".join(lines).encode()).hexdigest(),
                                  "lines": lines, "java": False, "launch_path": str(script_path)}}
                rows = {str(line): {"alert": {"issue_id": str(line), "start_line": line, "end_line": line},
                                    "scanner_api": None, "source": source} for line in (8, 9)}
                prepare_evidence(rows, root / "evidence", [], value_evidence=True, support=support)
                for line, matches in (("8", expected), ("9", True)):
                    anchor, = rows[line]["java_evidence"]["anchors"]
                    env, = [value for value in anchor["command_values"] if value["role"] == "environment"]
                    self.assertEqual(env.get("child_programs"), [name] if matches else None)
                    launch = "runtime_string_first_token" if line == "8" and matches else None
                    self.assertEqual(env.get("environment_launch"), launch)

    def test_request_query_slice_requires_matching_located_offsets(self):
        body = """package javax.servlet.http;
import java.io.File;
import java.net.URLDecoder;
interface HttpServletRequest { String getQueryString(); }
class Example {
    void inspect(HttpServletRequest request) throws Exception {
        String script = new File(Example.class.getClassLoader().getResource("fixture.sh").toURI().getPath()).getAbsolutePath();
        String query = request.getQueryString();
        String field = "sample=";
        int start = query.indexOf(field);
        if (start == -1) return;
        int end = query.indexOf("&", start);
        if (end == -1) return;
        String decoded = URLDecoder.decode(query.substring(start + field.length(), end), "UTF-8");
        Runtime.getRuntime().exec(new String[]{script}, new String[]{decoded});
        String other = request.getQueryString();
        String unproven = URLDecoder.decode(other.substring(start + field.length(), end), "UTF-8");
        Runtime.getRuntime().exec(new String[]{script}, new String[]{unproven});
    }
}
"""
        name = "src/main/resources/fixture.sh"
        script = '#!/bin/sh\necho "$OUTPUT"\n'
        support = {name: {"path": name, "sha256": sha256(script.encode()).hexdigest(),
                          "lines": script.splitlines(), "java": False}}
        source = {"file_id": "F0", "path": "Example.java", "sha256": sha256(body.encode()).hexdigest(),
                  "lines": body.splitlines()}
        rows = {str(line): {"alert": {"issue_id": str(line), "start_line": line, "end_line": line},
                            "scanner_api": None, "source": source} for line in (15, 18)}
        with TemporaryDirectory() as work:
            prepare_evidence(rows, Path(work) / "evidence", [], value_evidence=True, support=support)
        for line, expected in (("15", "*"), ("18", None)):
            with self.subTest(line=line):
                anchor, = rows[line]["java_evidence"]["anchors"]
                env, = [value for value in anchor["command_values"] if value["role"] == "environment"]
                self.assertEqual(env["origin"], "http_input_in_value")
                self.assertEqual(env.get("environment_control"), expected)
                if expected:
                    self.assertEqual({step["kind"] for step in env["environment_transformations"]},
                                     {"query_value_slice", "url_decode"})

    def test_environment_name_proof_preserves_whole_entries_and_rejects_content_guards(self):
        body = """package javax.servlet;
import java.io.File;
interface ServletRequest { String getParameter(String key); }
class Example {
    void inspect(ServletRequest request) throws Exception {
        String script = new File(Example.class.getClassLoader().getResource("fixture.sh").toURI().getPath()).getAbsolutePath();
        String value = request.getParameter("sample");
        Runtime.getRuntime().exec(new String[]{script}, new String[]{value});
        Runtime.getRuntime().exec(new String[]{script}, new String[]{"OUTPUT=" + value});
        if ("fixed".equals(value)) {
            Runtime.getRuntime().exec(new String[]{script}, new String[]{value});
        }
    }
}
"""
        name = "src/main/resources/fixture.sh"
        text = '#!/bin/sh\necho "$OUTPUT"\n'
        support = {name: {"path": name, "sha256": sha256(text.encode()).hexdigest(),
                          "lines": text.splitlines(), "java": False}}
        source = {"file_id": "F0", "path": "Example.java", "sha256": sha256(body.encode()).hexdigest(),
                  "lines": body.splitlines()}
        rows = {str(line): {"alert": {"issue_id": str(line), "start_line": line, "end_line": line},
                            "scanner_api": None, "source": source} for line in (8, 9, 11)}
        with TemporaryDirectory() as directory:
            prepare_evidence(rows, Path(directory) / "evidence", [], value_evidence=True, support=support)
        for issue, expected in (("8", "*"), ("9", "OUTPUT"), ("11", None)):
            with self.subTest(issue=issue):
                anchor, = rows[issue]["java_evidence"]["anchors"]
                env, = [value for value in anchor["command_values"] if value["role"] == "environment"]
                self.assertEqual(env["origin"], "http_input_in_value")
                self.assertEqual(env.get("environment_control"), expected)
                self.assertEqual(env.get("child_programs"), [name] if expected else None)
                self.assertEqual(env.get("child_program_candidates"), None if expected else [name])

    def test_runtime_operands_require_a_pinned_resource_and_no_directory_writer(self):
        body = """import java.io.File;
import java.net.URL;
class Example {
    private static File lookup(String name, ClassLoader loader) {
        URL url = loader.getResource(name);
        if (url != null) {
            try { return new File(url.toURI().getPath()); }
            catch (Exception ignored) {}
        }
        return null;
    }
    void inspect(String name) throws Exception {
        File directory = new File(System.getProperty("user.dir"));
        File pinned = lookup("fixture.sh", Example.class.getClassLoader());
        Runtime.getRuntime().exec(new String[]{pinned.getAbsolutePath()}, null, directory);
        File candidate = lookup(name, Example.class.getClassLoader());
        Runtime.getRuntime().exec(new String[]{candidate.getAbsolutePath()}, null, directory);
    }
}
"""
        resource = "src/main/resources/fixture.sh"
        script = "#!/bin/sh\nexit 0\n"
        support = {resource: {"path": resource, "sha256": sha256(script.encode()).hexdigest(),
                              "lines": script.splitlines(), "java": False}}
        rows = {}
        for name, text in (("Example", body), ("Writer", body.replace("Example", "Writer").replace(
                "File directory", 'System.setProperty("user.dir", name); File directory'))):
            source = {"file_id": "F0", "path": name + ".java", "sha256": sha256(text.encode()).hexdigest(),
                      "lines": text.splitlines()}
            for line in (15, 17):
                key = f"{name}:{line}"
                rows[key] = {"alert": {"issue_id": key, "start_line": line, "end_line": line},
                             "scanner_api": None, "source": source}
        with TemporaryDirectory() as directory:
            prepare_evidence(rows, Path(directory) / "evidence", [], value_evidence=True, support=support)
        items = plan_requests(rows, CONTEXTUAL_LAYOUT)

        def operand(issue, effect):
            paths = items[issue][0]["review_context"]["paths"]
            value, = (path for path in paths if path["Sink"]["effect"] == effect)
            return value

        pinned = operand("Example:15", "program_selection")
        self.assertEqual(pinned["value_origin"], "pinned_program")
        self.assertEqual(pinned["program_resource_ids"], ["F1"])
        self.assertEqual(operand("Example:17", "program_selection")["value_origin"], "unresolved")
        self.assertEqual(operand("Example:15", "working_directory")["value_origin"], "process_configuration")
        self.assertEqual(operand("Writer:15", "working_directory")["value_origin"], "unresolved")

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
        self.assertEqual(argument["Sink"]["effect"], "argument")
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
        self.assertNotIn("adjacent_start_line", details["anchors"][0])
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

    def test_prunes_constant_conditions_with_java_integer_semantics(self):
        body = """package javax.servlet;
interface ServletRequest { String getParameter(String key); }
class Example {
    void inspect(ServletRequest request) throws Exception {
        String input = request.getParameter("field");
        int offset = 86;
        String selected;
        if ((7 * 42) - offset > 200) selected = "fixed";
        else selected = input;
        Runtime.getRuntime().exec(selected);
        String wrapped = (2147483647 + 1 < 0 && (byte) 257 == 1) ? "fixed" : input;
        Runtime.getRuntime().exec(wrapped);
        String selectedBySwitch;
        switch ((byte) 257) {
            case 1: selectedBySwitch = "fixed"; break;
            default: selectedBySwitch = input;
        }
        Runtime.getRuntime().exec(selectedBySwitch);
    }
}
"""
        source = {"file_id": "F0", "path": "Example.java", "sha256": sha256(body.encode()).hexdigest(),
                  "lines": body.splitlines()}
        rows = {str(line): {"alert": {"issue_id": str(line), "start_line": line, "end_line": line},
                            "scanner_api": None, "source": source} for line in (10, 12, 18)}
        with TemporaryDirectory() as directory:
            prepare_evidence(rows, Path(directory) / "evidence", [], value_evidence=True)
        for key, (_, request) in plan_requests(rows, CONTEXTUAL_LAYOUT).items():
            paths = json.loads(request["prompt"])["command_context"]["paths"]
            self.assertEqual([path["value_origin"] for path in paths], ["fixed_text"], key)
            self.assertEqual(paths[0]["Source"], [], key)
        trace = rows["10"]["java_evidence"]["anchors"][0]["command_values"][0]
        self.assertTrue({6, 8} <= set(trace["step_lines"]))

    def test_pinned_factory_paths_reach_the_adjacent_start(self):
        body = """package javax.servlet;
interface ServletRequest { java.util.Enumeration<String> getParameterNames(); }
class Example {
    void inspect(ServletRequest request) throws Exception {
        var names = request.getParameterNames();
        String text = "fixed";
        boolean searching = true;
        while (names.hasMoreElements() && searching) {
            text = names.nextElement();
            searching = false;
        }
        String actual = fixture.Factory.make().copy(text);
        var builder = new ProcessBuilder();
        var arguments = java.util.List.of("fixture", actual);
        builder.command(arguments);
        builder.start();
    }
}
"""
        snippets = {
            "src/main/java/fixture/Copy.java": "package fixture; public interface Copy { String copy(String input); }",
            "src/main/java/fixture/Primary.java": """package fixture;
public class Primary implements Copy {
    public String copy(String input) { return new StringBuilder(input).toString(); }
}
""",
            "src/main/java/fixture/Fallback.java": """package fixture;
public class Fallback implements Copy {
    public String copy(String input) { return input; }
}
""",
            "src/main/java/fixture/Factory.java": """package fixture;
public class Factory {
    public static Copy make() {
        var props = new java.util.Properties();
        try (var src = Factory.class.getClassLoader().getResourceAsStream("fixture.properties")) {
            if (src == null) return new Fallback();
            props.load(src);
            String name = "fixture." + props.getProperty("type");
            Class<?> type = Class.forName(name);
            return (Copy) type.getConstructor().newInstance();
        } catch (Exception error) {
            return new Fallback();
        }
    }
}
""",
            "src/main/resources/fixture.properties": "type=Primary\n",
        }
        support = {name: {"path": name, "sha256": sha256(text.encode()).hexdigest(),
                          "lines": text.splitlines(), "java": name.endswith(".java")}
                   for name, text in snippets.items()}
        row = {"alert": {"issue_id": "factory", "start_line": 15, "end_line": 15}, "scanner_api": None,
               "source": {"file_id": "F0", "path": "Example.java", "sha256": sha256(body.encode()).hexdigest(),
                          "lines": body.splitlines()}}
        rows = {"factory": row}
        with TemporaryDirectory() as directory:
            prepare_evidence(rows, Path(directory) / "evidence", [], value_evidence=True, support=support)
        _, request = plan_requests(rows, CONTEXTUAL_LAYOUT)["factory"]
        prompt = json.loads(request["prompt"])
        context = prompt["command_context"]
        self.assertEqual(context["execution"], {"file_id": "F0", "line": 16, "relation": "adjacent_start_same_receiver"})
        trace, = [path for path in context["paths"] if path["value_origin"] == "http_input_in_value"]
        self.assertEqual(trace["Sink"]["argv_index"], 1)
        self.assertEqual(trace["Source"], [{"file_id": "F0", "line": 5}])
        helpers = {item["file_id"]: Path(item["path"]).name for item in prompt["files"][1:]}
        files = {helpers[ref["file_id"]] for ref in trace["Steps"] if ref["file_id"] != "F0"}
        self.assertEqual(files, {"Factory.java", "Primary.java", "Fallback.java", "fixture.properties"})

    def test_base64_dependency_reaches_environment_and_respects_byte_array_writes(self):
        body = """package javax.servlet;
import org.apache.commons.codec.binary.Base64;
interface ServletRequest { String getParameter(String key); }
class Example {
    void inspect(ServletRequest request) throws Exception {
        String text = request.getParameter("value");
        var bytes = Base64.encodeBase64(text.getBytes());
        var decoded = new String(Base64.decodeBase64(bytes));
        Runtime.getRuntime().exec(new String[]{"fixture"}, new String[]{decoded});
        byte[] changed = text.getBytes();
        changed[0] = 0;
        Runtime.getRuntime().exec(new String[]{"fixture"}, new String[]{new String(changed)});
    }
}
"""
        codec = """package org.apache.commons.codec.binary;
public class Base64 {
    public static byte[] encodeBase64(byte[] input) { return input; }
    public static byte[] decodeBase64(byte[] input) { return input; }
}
"""
        name = "src/main/java/org/apache/commons/codec/binary/Base64.java"
        support = {name: {"path": name, "sha256": sha256(codec.encode()).hexdigest(),
                          "lines": codec.splitlines(), "java": True}}
        source = {"file_id": "F0", "path": "Example.java", "sha256": sha256(body.encode()).hexdigest(),
                  "lines": body.splitlines()}
        rows = {str(line): {"alert": {"issue_id": str(line), "start_line": line, "end_line": line},
                            "scanner_api": None, "source": source} for line in (9, 12)}
        with TemporaryDirectory() as directory:
            prepare_evidence(rows, Path(directory) / "evidence", [], value_evidence=True, support=support)
        items = plan_requests(rows, CONTEXTUAL_LAYOUT)
        before, after = (items[key][0]["review_context"]["paths"] for key in ("9", "12"))
        trace, = [path for path in before if path["Sink"]["effect"] == "environment"]
        self.assertEqual(trace["value_origin"], "http_input_in_value")
        self.assertEqual(trace["Source"], [reference(6)])
        self.assertTrue({7, 8} <= {ref["line"] for ref in trace["Steps"]})
        untracked, = [path for path in after if path["Sink"]["effect"] == "environment"]
        self.assertEqual(untracked["value_origin"], "unresolved")
