import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from analyzers.path_traversal.evidence.path_citation_selection import (
    INSUFFICIENT, assess_selection, complete_visible_citations, derive_fixed_explanation, plan_selection,
    review_explanation_support, run_citation_selection,
)
from analyzers.path_traversal.evidence.path_citation_audit import check_citations
from analyzers.path_traversal.evidence.path_java_explanations import verified_factory_support
from analyzers.path_traversal.path_llm_experiment import audit_citations


class PathCitationSelectionTest(unittest.TestCase):
    def setUp(self):
        alert = {"issue_id": "fixture", "cwe": "CWE-22", "start_line": 4, "end_line": 4}
        api = {"file_id": "F0", "line": 4, "owner": "java.io.File", "method": "exists"}
        steps = [{"file_id": "F0", "line": 2, "role": "list_remove_index"},
                 {"file_id": "F0", "line": 3, "role": "list_get_by_index"}]
        payload = {"alert": alert, "file_operand_evidence": [{
            "api": api, "path_operand": {**api, "position": "receiver"},
            "java_value": {"supporting_steps": steps},
        }]}
        self.row = {"alert": alert,
                    "source": {"file_id": "F0", "lines": ["", "items.remove(0);", "String value = items.get(1);", "file.exists();"]},
                    "helpers": []}
        self.original = {"system": "classification", "format": {}, "prompt": json.dumps(payload)}
        self.archived = {"verdict": "LIKELY_FP", "citations": [{"file_id": "F0", "line": 3}]}

    def test_selection_schema_binds_each_role_and_keeps_the_saved_verdict(self):
        _, request, metrics = plan_selection(self.row, self.original, self.archived)
        definitions = request["format"]["properties"]["citations_by_role"]["properties"]["operand_1"]
        self.assertEqual(definitions["required"], ["list_remove_index", "list_get_by_index"])
        self.assertEqual(definitions["properties"]["list_remove_index"]["enum"], ["F0:2", INSUFFICIENT])
        self.assertEqual(definitions["properties"]["list_get_by_index"]["enum"], ["F0:3", INSUFFICIENT])
        self.assertEqual(json.loads(request["prompt"])["verdict"], "LIKELY_FP")
        self.assertEqual(metrics, {"before_hits": 1, "required_roles": 2})

    def test_offline_completion_uses_a_visible_unique_line_without_editing_response(self):
        payload = json.loads(self.original["prompt"])
        payload["files"] = [{"file_id": "F0", "numbered_source": (
            "F0:2 items.remove(0);\nF0:3 String value = items.get(1);\nF0:4 file.exists();"
        )}]
        original = {**self.archived, "explanation": "The path comes from the selected list entry."}
        before = check_citations(payload, original)
        self.assertEqual(before["status"], "MISSING_DECISIVE_CITATIONS")
        added, = complete_visible_citations(payload, original, before, 5)
        self.assertEqual(added, {"reference": {"file_id": "F0", "line": 2}, "code": "items.remove(0);",
                                 "roles": ["list_remove_index"]})
        augmented = {**original, "citations": [*original["citations"], added["reference"]]}
        self.assertEqual(check_citations(payload, augmented)["status"], "CITED")
        self.assertEqual(original["citations"], [{"file_id": "F0", "line": 3}])
        self.assertEqual(complete_visible_citations(payload, original, before, 1), [])
        self.assertEqual(complete_visible_citations(payload, {**original, "verdict": "UNKNOWN"}, before, 5), [])

        value = payload["file_operand_evidence"][0]["java_value"]
        value["supporting_steps"].append({"file_id": "F0", "line": 1, "role": "list_remove_index"})
        payload["files"][0]["numbered_source"] = "F0:1 items.remove(1);\n" + payload["files"][0]["numbered_source"]
        self.assertEqual(complete_visible_citations(payload, original, check_citations(payload, original), 5), [])

    def test_offline_completion_uses_the_file_operation_on_the_cited_route(self):
        payload = json.loads(self.original["prompt"])
        payload["files"] = [{"file_id": "F0", "numbered_source": (
            "F0:1 readInput();\nF0:3 File file = new File(name);\nF0:4 file.exists();"
        )}]
        payload["project_flow"] = {"operations": [{
            "target": {"file_id": "F0", "line": 4, "owner": "java.io.File", "method": "exists",
                       "path_input": "receiver"},
            "paths": [{"source": {"file_id": "F0", "line": 1}, "steps": [{"file_id": "F0", "line": 3}]}],
        }]}
        response = {"verdict": "LIKELY_TP", "citations": [{"file_id": "F0", "line": 1}, {"file_id": "F0", "line": 3}]}
        before = check_citations(payload, response)
        added, = complete_visible_citations(payload, response, before, 5)
        self.assertEqual(added["roles"], ["file_operation"])
        self.assertEqual(added["reference"], {"file_id": "F0", "line": 4})
        payload["files"][0]["numbered_source"] = "F0:1 readInput();\nF0:3 File file = new File(name);"
        self.assertEqual(complete_visible_citations(payload, response, before, 5), [])

    def test_completion_audit_preserves_reference_score_and_raw_citations(self):
        payload = json.loads(self.original["prompt"])
        payload["files"] = [{"file_id": "F0", "numbered_source": "F0:2 items.remove(0);\nF0:3 items.get(1);"}]
        row = {**self.row, "source": {**self.row["source"], "path": "Example.java"}}
        request = {**self.original, "prompt": json.dumps(payload), "format": {"properties": {"citations": {"maxItems": 5}}}}
        response = {**self.archived, "explanation": "The list removes an item before looking up index 1."}
        manifest = {"model_digest": "fixture"}
        config = {"evidence_sha256": "fixture", "analysis_id": "fixture"}
        record = ({"request_sha256": "fixture"}, {"saved": True})
        with (TemporaryDirectory() as temp,
              patch("analyzers.path_traversal.path_llm_experiment.load_saved_reviews",
                    return_value=(manifest, config, {"fixture": (row, request)}, {"fixture": record})),
              patch("analyzers.path_traversal.path_llm_experiment.scoring_inputs",
                    return_value=({}, {"Example": False}, "reference")),
              patch("analyzers.path_traversal.path_llm_experiment.verify_saved_assessment", return_value=response),
              patch("common.ollama_review.requests.Session") as ollama):
            folder = Path(temp)
            report = audit_citations(folder / "evidence.jsonl", folder / "llm",
                                     collection=folder / "collection", reference_labels=folder / "labels.json")
            ollama.assert_not_called()
        completion = report["citation_completion"]
        self.assertEqual(report["counts"], {"MISSING_DECISIVE_CITATIONS": 1})
        self.assertEqual(completion["counts_after"], {"CITED": 1})
        self.assertEqual([completion[key] for key in ("labels_correct_before", "labels_correct_after", "verdicts_changed")],
                         [1, 1, 0])
        self.assertEqual(report["cases"][0]["model_citations"], self.archived["citations"])

    def test_switch_support_requires_selector_assignment_return_and_exact_operation(self):
        code = [
            "String path = pick(input);", "new File(path).exists();", "String selector = \"XYZ\";",
            "char option = selector.charAt(1);", "switch (option) {", "case 'Y':",
            'chosen = "fixed.txt";', "return chosen;",
        ]
        api = {"file_id": "F0", "line": 2, "owner": "java.io.File", "method": "exists"}
        value = {"origin": "fixed_value", "supporting_steps": [
            {"file_id": "F0", "line": n, "role": role} for n, role in enumerate((
                "verified_helper_call", "unused", "local_definition", "constant_string_index",
                "constant_switch_selector", "switch_case_selected", "local_assignment", "helper_return",
            ), 1)
        ]}
        payload = {"files": [{"file_id": "F0", "numbered_source": "\n".join(
            f"F0:{n} {text}" for n, text in enumerate(code, 1))}],
            "file_operand_evidence": [{"api": api, "path_operand": {**api, "position": "receiver"},
                                       "java_value": value}]}
        row = {**self.row, "source": {"file_id": "F0", "lines": code}}
        response = {"verdict": "LIKELY_FP", "explanation": "Hàm trả về một giá trị cố định.",
                    "citations": [{"file_id": "F0", "line": 2}]}
        audit = check_citations(payload, response)
        additions, status, _ = review_explanation_support(row, payload, response, audit, 5)
        self.assertIsNone(status)
        self.assertEqual({entry["reference"]["line"] for entry in additions}, {1, 3, 4, 5, 6, 7, 8})
        self.assertEqual(response["citations"], [{"file_id": "F0", "line": 2}])
        payload["files"][0]["numbered_source"] = payload["files"][0]["numbered_source"].replace("case 'Y':", "case 'X':")
        additions, status, _ = review_explanation_support(row, payload, response, audit, 5)
        self.assertEqual((additions, status), ([], "EVIDENCE_GAP"))

    def test_header_support_selects_the_verified_read_and_abstains_on_unverified_origin(self):
        text = "F0:2 request.getHeaders(key);\nF0:3 if (headers.hasMoreElements()) {\nF0:4 value = headers.nextElement();\nF0:5 open(value);"
        def ref(n):
            return {"file_id": "F0", "line": n}
        value = {"origin": "possible_external_input_in_expression", "request_input_branch": {
            "guards_true": [ref(3)], "input_steps": [
                {**ref(2), "role": "http_header_enumeration"}, {**ref(4), "role": "header_element_from_receiver"},
            ]}, "steps": [{**ref(4), "role": "local_assignment"}]}
        target = {**ref(5), "api_line": 5, "owner": "java.nio.file.Files",
                  "method": "newInputStream", "path_input": "argument_1", "java_operand_value": value}
        payload = {"files": [{"file_id": "F0", "numbered_source": text}], "project_flow": {"operations": [{
            "target": target, "status": "candidate_paths", "paths": [{"source": ref(2), "steps": [ref(3), ref(4)]}],
        }]}}
        response = {"verdict": "LIKELY_TP", "explanation": "Đường dẫn lấy từ header HTTP.",
                    "citations": [ref(2), ref(5)]}
        audit = check_citations(payload, response)
        additions, status, _ = review_explanation_support(self.row, payload, response, audit, 5)
        self.assertIsNone(status)
        self.assertEqual([n["reference"] for n in additions], [ref(3), ref(4)])
        value["origin"] = "unknown"
        additions, status, _ = review_explanation_support(self.row, payload, response, audit, 5)
        self.assertEqual((additions, status), ([], "EVIDENCE_GAP"))

    def test_factory_support_requires_all_attributed_returns_to_forward_the_fixed_argument(self):
        code = {
            ("F0", 2): "Resolver target = Factory.create();", ("F0", 3): 'String fixed = "report";',
            ("F0", 4): "String name = target.resolve(fixed);", ("F0", 5): "new File(name).exists();",
            ("F1", 2): "public String resolve(String input) {", ("F1", 3): "String value = input;",
            ("F1", 4): "return value;", ("F2", 2): "public String resolve(String input) {",
            ("F2", 3): "String value = new StringBuilder(input).toString();", ("F2", 4): "return value;",
            ("F3", 1): "resolver=Fallback",
        }
        roles = [("F0", 2, "factory_call"), ("F0", 3, "local_definition"), ("F0", 4, "actual_argument_1"),
                 ("F0", 4, "verified_dispatch_return"), ("F3", 1, "factory_resource_target")]
        roles += [(fid, n, role) for fid in ("F1", "F2")
                  for n, role in ((2, "dispatch_target_method"), (4, "helper_return"))]
        steps = [{"file_id": fid, "line": n, "role": role} for fid, n, role in roles]
        value = {"origin": "fixed_value", "resolved_dispatch": {"references": steps}, "supporting_steps": steps}
        item = {"api": {"file_id": "F0", "line": 5}, "java_value": value}
        support = verified_factory_support(item, code)
        self.assertEqual([ref["file_id"] for role, ref in support if role == "dispatch_value_transfer"], ["F1", "F2"])
        code["F0", 3] = "String fixed = helper.getLabel(input);"
        code["F4", 1] = "public String getLabel(String input) {"
        code["F4", 2] = 'return "report";'
        code["F4", 3] = "}"
        steps[:] = [step for step in steps if step["role"] != "local_definition"]
        steps.extend({"file_id": fid, "line": line, "role": role} for fid, line, role in (
            ("F0", 3, "verified_helper_call"), ("F0", 3, "verified_dispatch_return"),
            ("F0", 3, "actual_argument_1"),
            ("F4", 1, "dispatch_target_method"), ("F4", 2, "helper_return"),
        ))
        support = verified_factory_support(item, code)
        self.assertIn(("fixed_argument_helper_return", steps[-1]), support)
        self.assertEqual([ref["file_id"] for role, ref in support if role == "dispatch_value_transfer"], ["F1", "F2"])
        code["F2", 3] = 'String value = "other";'
        self.assertEqual(verified_factory_support(item, code), [])

    def test_derived_list_explanation_passes_audit_without_overwriting_the_original(self):
        payload = json.loads(self.original["prompt"])
        codes = ['items.add("drop");', "items.add(untrusted);", 'items.add("report");', "items.remove(0);",
                 "String value = items.get(1);", "new java.io.File(value).exists();"]
        payload["files"] = [{"file_id": "F0", "numbered_source": "\n".join(
            f"F0:{line} {code}" for line, code in enumerate(codes, 1))}]
        item = payload["file_operand_evidence"][0]
        item["api"]["line"] = item["path_operand"]["line"] = 6
        value = item["java_value"]
        value["origin"] = "fixed_value"
        value["supporting_steps"] = [{"file_id": "F0", "line": line, "role": role}
                                     for line, role in ((3, "list_append"), (4, "list_remove_index"),
                                                        (5, "list_get_by_index"))]
        row = {**self.row, "source": {"file_id": "F0", "lines": codes}}
        response = {**self.archived, "explanation": "Đường dẫn luôn nằm trong thư mục."}
        result = derive_fixed_explanation(row, payload, response)
        self.assertEqual(result["audit_status"], "CITED")
        self.assertEqual(result["verdict"], response["verdict"])
        self.assertEqual({ref["line"] for ref in result["references"]}, {3, 4, 5, 6})
        self.assertIn("Giới hạn thư mục cần được kiểm tra riêng", result["explanation"])
        self.assertEqual(response["explanation"], "Đường dẫn luôn nằm trong thư mục.")
        payload["files"][0]["numbered_source"] = payload["files"][0]["numbered_source"].replace('F0:3 items.add("report");\n', "")
        self.assertIsNone(derive_fixed_explanation(row, payload, response))

    def test_unsupported_containment_claim_is_flagged_without_adding_citations(self):
        payload = json.loads(self.original["prompt"])
        payload["project_flow"] = {"operations": [{
            "target": {"java_operand_value": {"origin": "configuration_value"}},
        }]}
        response = {**self.archived, "explanation": "Đường dẫn luôn nằm trong thư mục đã cấu hình."}
        additions, status, reason = review_explanation_support(self.row, payload, response,
                                                              check_citations(payload, response), 5)
        self.assertEqual((additions, status), ([], "EXPLANATION_CONFLICT"))
        self.assertIn("giới hạn thư mục", reason)

    def test_selection_can_abstain_and_cannot_swap_roles(self):
        _, request, metrics = plan_selection(self.row, self.original, self.archived)
        row = {**metrics, "response_schema": request["format"]}

        def result(removal):
            response = {"citations_by_role": {"operand_1": {"list_remove_index": removal, "list_get_by_index": "F0:3"}},
                        "explanation": "Giá trị đọc tại F0:3 cần đối chiếu với thao tác xóa."}
            return {"ollama_response": {"done": True, "done_reason": "stop", "prompt_eval_count": 20,
                                        "response": json.dumps(response)}}

        accepted = result(INSUFFICIENT)
        assess_selection(accepted, row)
        self.assertEqual(accepted["citation_selection"]["cited_roles"], 1)
        with self.assertRaisesRegex(ValueError, "không thuộc vai trò"):
            assess_selection(result("F0:3"), row)
        complete = result("F0:2")
        assess_selection(complete, row)
        self.assertEqual(complete["citation_selection"]["cited_roles"], 2)

    def test_missing_evidence_skips_the_model_request(self):
        audit, request, metrics = plan_selection(
            self.row, self.original, {**self.archived, "verdict": "LIKELY_TP"})
        self.assertEqual(audit["status"], "EVIDENCE_GAP")
        self.assertIsNone(request)
        self.assertIsNone(metrics)

    def test_compact_context_preserves_role_choices_and_referenced_helper_code(self):
        payload = json.loads(self.original["prompt"])
        helper_line = "F1:004 return value;"
        payload["files"] = [
            {"file_id": "F0", "numbered_source": "F0:002 items.remove(0);\nF0:020 unrelated();"},
            {"file_id": "F1", "numbered_source": f"{helper_line}\nF1:020 unrelated();"},
        ]
        payload["file_operand_evidence"][0]["helper_context"] = {"file_id": "F1", "line": 4}
        original = {**self.original, "prompt": json.dumps(payload)}
        _, default, _ = plan_selection(self.row, original, self.archived)
        _, compact, _ = plan_selection(self.row, original, self.archived, compact_context=True)
        full_prompt, compact_prompt = json.loads(default["prompt"]), json.loads(compact["prompt"])
        self.assertEqual(compact["format"], default["format"])
        self.assertEqual(compact_prompt["citation_choices"], full_prompt["citation_choices"])
        self.assertEqual(compact_prompt["verdict"], full_prompt["verdict"])
        self.assertEqual([file["numbered_source"] for file in compact_prompt["evidence"]["files"]],
                         ["F0:002 items.remove(0);", helper_line])

    def test_missing_only_completes_without_ollama_when_all_cases_are_cited(self):
        cited = {**self.archived, "citations": [{"file_id": "F0", "line": 2}, {"file_id": "F0", "line": 3}]}
        with TemporaryDirectory() as temp, patch("common.ollama_review.requests.Session") as ollama:
            output = Path(temp) / "review"
            run_citation_selection([(self.row, self.original, cited)], {"model_digest": "fixture"},
                                   "fixture", Path("saved"), output, 60, missing_only=True)
            ollama.assert_not_called()
            summary = json.loads((output / "summary.json").read_text())
            self.assertEqual(summary["skipped"], {"fixture": "CITED"})
            self.assertEqual(summary["coverage"]["cases"], 0)
