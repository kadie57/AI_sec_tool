import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from analyzers.path_traversal.evidence.path_citation_selection import (
    INSUFFICIENT, assess_selection, plan_selection, run_citation_selection,
)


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
