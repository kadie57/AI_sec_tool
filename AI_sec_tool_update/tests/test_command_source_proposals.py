from copy import deepcopy
import unittest

from analyzers.command_injection.command_evidence_ids import build_evidence
from analyzers.command_injection.command_source_proposals import attach_verified_paths, merge_verified_paths, verify_candidate


def ref(line, file_id="F0"):
    return {"file_id": file_id, "line": line}


class CommandSourceProofTest(unittest.TestCase):
    def setUp(self):
        self.path = {
            "path_id": "P1", "value_origin": "http_input_in_value", "Source": [ref(2, "F1")],
            "Steps": [ref(2), ref(3), ref(3, "F1")],
            "Sink": {"file_id": "F0", "line": 4, "argument_line": 4, "operand_index": 0, "argv_index": None,
                     "role": "command_text", "effect": "program_selection"},
        }
        self.row = {
            "alert": {"start_line": 4, "end_line": 4},
            "source": {"path": "Example.java", "file_id": "F0", "sha256": "example",
                       "lines": ["void review() {", "String value = requestValue();", "String copy = value;", "launch(copy);"]},
            "helpers": [{"path": "Input.java", "file_id": "F1", "sha256": "input",
                         "lines": ["String requestValue() {", "String value = request.getParameter(key);", "return value;"]}],
            "review_context": {"paths": [self.path]},
        }
        self.candidate = {
            "source": {"proposal_id": "source-1", "path": "Example.java", "line": 2,
                       "definition": {"path": "Input.java", "line": 1, "end_line": 3},
                       "proposal_citation": {"section": "definition", "line": 2}},
            "nodes": [{"path": "Example.java", "line": 2}, {"path": "Example.java", "line": 3},
                      {"path": "Example.java", "line": 4}],
        }
        self.operand = {"path": "Example.java", "api_line": 4, "argument_line": 4, "process_start_line": 4,
                        "operand_index": 0}

    def test_selectable_card_requires_grounded_return_transfer_and_process_operand(self):
        status, proofs = verify_candidate(self.row, self.operand, self.candidate)
        self.assertEqual(status, "eligible")
        merge_verified_paths(self.row, self.row, proofs)
        context = self.row["review_context"]
        attach_verified_paths(self.row, context)
        self.assertEqual(len(context["paths"]), 1)
        _, cards = build_evidence(self.row, context["paths"], check_proof=True)
        card, = cards.values()
        self.assertEqual(card["source_proposal_ids"], ["source-1"])
        self.assertEqual(card["references"]["proposal_call"], [ref(2)])
        self.assertEqual(card["references"]["proposal_definition"], [ref(2, "F1")])

    def test_unverified_transfer_fixed_value_and_missing_start_are_never_promoted(self):
        other_transfer = deepcopy(self.candidate)
        other_transfer["nodes"][1] = {"path": "Other.java", "line": 3}
        self.assertEqual(verify_candidate(self.row, self.operand, other_transfer), ("joern_transfer_unverified", []))
        self.assertEqual(verify_candidate(self.row, {**self.operand, "process_start_line": None}, self.candidate),
                         ("process_start_unverified", []))
        self.path.update(value_origin="fixed_text", Source=[])
        self.assertEqual(verify_candidate(self.row, self.operand, self.candidate), ("fixed_operand", []))
