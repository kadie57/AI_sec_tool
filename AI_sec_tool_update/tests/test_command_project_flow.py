from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from analyzers.command_injection import command_project_flow as project_flow
from analyzers.command_injection.command_evidence_ids import resolve_evidence
from analyzers.command_injection.command_joern_cards import crosscheck_value, joern_cards


class CommandProjectFlowTest(unittest.TestCase):
    def test_joern_candidates_report_the_exact_runtime_argument_separately(self):
        path = "Example.java"
        row = {"source": {"path": path, "file_id": "F0"}, "java_evidence": {"anchor_status": "one_typed_api",
               "anchors": [{"role": "runtime_string_exec", "owner": "java.lang.Runtime", "method": "exec",
                            "line": 3, "argument_lines": [3, 3]}]}}
        source = {"path": path, "line": 2, "name": "getHeader"}
        joern_output = "\n".join((
            "PATH_FLOW\tSOURCE\t0\t1",
            "PATH_FLOW\tSINK\t0\t1\t1",
            "PATH_FLOW\tCOUNT\t0\t0",
            "COMMAND_SINK_BINDING\t1\tjava_location",
            "PATH_FLOW\tSINK\t1\t1\t1",
            "PATH_FLOW\tCOUNT\t1\t1",
            "PATH_FLOW\tNODE\t1\t0\t0\tExample.java\t2\tprocess\tCall",
            "PATH_FLOW\tNODE\t1\t0\t0\tExample.java\t3\tprocess\tIdentifier",
        ))
        with TemporaryDirectory() as directory:
            root = Path(directory)
            code = b'class Example {\n  String header = "fixed";\n  Object environment = header;\n}\n'
            (root / path).write_bytes(code)
            output = root / "joern"
            with (patch.object(project_flow, "stage_classpath", return_value=[]),
                  patch.object(project_flow, "read_servlet_sites", return_value=([source], 0)),
                  patch.object(project_flow, "run_joern_script", return_value=joern_output)):
                summary = project_flow.prepare_project_flows(
                    {"issue": row}, root, {path: sha256(code).hexdigest()}, [], {}, output, "sha256:" + "a" * 64,
                    include_step_text=True,
                )
            query = (output / "graph/endpoints.tsv").read_text()
            self.assertIn("sink\t1\tExample.java\t3\texec\t2\tjava.lang.Runtime\t2\n", query)
        self.assertEqual(summary["warnings_with_candidates"], 1)
        self.assertEqual(summary["operands_with_candidates"], 1)
        self.assertEqual(summary["operands_bound_by_java_location"], 1)
        command, environment = row["joern"]["operands"]
        self.assertEqual(command["status"], "no_candidate_path")
        self.assertEqual(environment["role"], "environment")
        self.assertEqual(environment["binding"], "java_location_and_arity")
        self.assertEqual(environment["candidates"][0]["nodes"][-1]["line"], 3)
        self.assertEqual(environment["candidates"][0]["nodes"][-1]["code"], "Object environment = header;")
        same_source = [{"file_id": "F0", "line": 2}]
        java_paths = [
            {"path_id": "P1", "value_origin": "http_input_in_value", "Source": same_source,
             "Sink": {"operand_index": 0}},
            {"path_id": "P2", "value_origin": "http_input_in_value", "Source": same_source,
             "Sink": {"operand_index": 1}},
        ]
        context = project_flow.candidate_context(row, java_paths)
        self.assertTrue(context["candidate_only"])
        self.assertEqual(context["operands"][1]["candidate_sources"][0]["java_path_ids_same_source_and_operand"], ["P2"])

    def test_mapped_joern_steps_are_selectable_context_but_cannot_supply_java_proof_roles(self):
        source = {"path": "Example.java", "file_id": "F0", "lines": ["input();", "", "launch(value);"]}
        operand = {"path": "Example.java", "api": "java.lang.Runtime.exec", "role": "environment",
                   "joern_argument_index": 2, "operand_index": 1, "api_line": 3, "argument_line": 3,
                   "process_start_line": 3, "candidates": [
                       {"source": {"path": "Example.java", "line": 1, "name": "input"},
                        "nodes": [{"path": "Example.java", "line": 1, "code": "input();"},
                                  {"path": "Helper.java", "line": 4, "code": "return value;", "node_type": "Return"}]},
                   ]}
        baseline = {"source": source, "helpers": [], "joern": {"operands": [operand]}}
        assessed = {"source": {**source, "lines": source["lines"].copy()}, "helpers": []}
        paths = [{"path_id": "P1", "Source": [{"file_id": "F0", "line": 1}], "Steps": [],
                  "Sink": {"line": 3, "operand_index": 1, "argv_index": None}}]
        cards = joern_cards(baseline, assessed, paths)
        self.assertEqual(assessed["helpers"][0]["lines"][3], "return value;")
        self.assertEqual(cards["J1"]["java_path_ids_same_source_and_operand"], ["P1"])
        self.assertEqual(cards["J1"]["references"]["joern_steps"], [{"file_id": "F1", "line": 4}])
        submitted = {"evidence_ids": ["J1"], "verdict": "LIKELY_TP", "explanation": "Candidate flow."}
        result, error = resolve_evidence(submitted, cards)
        self.assertEqual(error, "joern_candidate_requires_java_evidence")
        self.assertEqual(result["path_ids"], [])
        self.assertEqual(result["citations"], [])
        self.assertIn({"file_id": "F1", "line": 4}, result["joern_citations"])
        result, error = resolve_evidence({**submitted, "verdict": "UNKNOWN"}, cards)
        self.assertIsNone(error)
        self.assertTrue(result["joern_citations"])

    def test_builder_candidate_keeps_configuration_and_start_separate(self):
        java = {
            "anchor_status": "one_typed_api",
            "anchors": [{"role": "builder_vector_config", "line": 7, "method": "command", "argument_lines": [7, 8],
                         "owner": "java.lang.ProcessBuilder", "effective_start_line": 10}],
            "start_candidates_same_receiver": [{"line": 10}],
        }
        row = {"source": {"path": "Example.java"}, "java_evidence": java}
        _, operands = project_flow.process_operands(row)
        self.assertEqual([(item["joern_argument_index"], item["argv_index"]) for _, item in operands], [(1, 0), (2, 1)])
        self.assertEqual(operands[1][1]["argument_line"], 8)
        self.assertEqual(operands[1][1]["process_start_line"], 10)
        java["start_candidates_same_receiver"] = [{"line": 11}]
        _, unresolved = project_flow.process_operands(row)
        self.assertIsNone(unresolved[1][1]["process_start_line"])

    def test_crosscheck_marks_independence_only_with_complete_paths_at_the_same_operand(self):
        value = {"file_id": "F0", "line": 1}
        target = {"file_id": "F0", "line": 2}
        path = {"path_id": "P1", "Source": [], "Steps": [value], "value_origin": "fixed_text",
                "Sink": {**target, "argument_line": 2, "operand_index": 0, "argv_index": 1}}
        row = {"source": {"file_id": "F0", "lines": ['String name = "fixed";', "consume(name);"]},
               "helpers": [], "review_context": {"paths": [path]}}
        cards = {"E1": {"path_id": "P1", "references": {"value_determination": [value]}}}
        operand = {"api_line": 2, "operand_index": 0}
        check, refs = crosscheck_value(row, operand, [], cards)
        self.assertEqual(check["status"], "conflicts_with_verified_java_value")
        self.assertEqual(refs, [value])
        row["review_context"]["paths"].append({**path, "path_id": "P2", "value_origin": "unresolved",
                                              "Sink": {**path["Sink"], "argv_index": 2}})
        self.assertEqual(crosscheck_value(row, operand, [], cards)[0]["status"], "java_link_unverified")
        self.assertEqual(crosscheck_value(row, {**operand, "argv_index": 1}, [], cards)[0]["status"],
                         "conflicts_with_verified_java_value")
