import unittest

from analyzers.path_traversal.evidence.path_citation_audit import (
    check_citations, citation_candidates, flow_citation_candidates,
)


def ref(line, file_id="F0"):
    return {"file_id": file_id, "line": line}


def audit(steps, citations):
    prompt = {"file_operand_evidence": [{
        "api": {**ref(60), "owner": "java.io.FileInputStream", "method": "<init>"},
        "path_operand": {**ref(60), "position": "argument_1"},
        "java_value": {"supporting_steps": steps},
    }]}
    return check_citations(prompt, {"verdict": "LIKELY_FP", "citations": citations})


def flow_check(verdict, citations, paths=(), *, status="candidate_paths", value=None):
    target = {**ref(61), "api_line": 60, "path_input": "argument_1",
              "owner": "java.io.FileInputStream", "method": "<init>", "java_operand_value": value}
    prompt = {"project_flow": {"operations": [{"target": target, "status": status, "paths": paths}]}}
    return check_citations(prompt, {"verdict": verdict, "citations": citations})


class PathCitationAuditTest(unittest.TestCase):
    def test_shortlist_uses_the_same_roles_and_visible_source_lines(self):
        steps = [
            {**ref(1), "role": "fixed_alternative_list_remove_index"},
            {**ref(2, "F1"), "role": "fixed_alternative_list_get_by_index"},
            {**ref(3, "F1"), "role": "list_get_by_index"},
            {**ref(9, "F2"), "role": "list_get_by_index"},
            {**ref(2), "role": "jvm_working_directory"},
        ]
        lines = {"F0": ["  values.remove(0);", "String unrelated = fixed;"],
                 "F1": ["", "  return values.get(1);", "    "]}
        options = {item["role"]: item["references"] for item in citation_candidates(steps, lines)}
        self.assertEqual(options, {
            "list_remove_index": [{**ref(1), "code": "values.remove(0);"}],
            "list_get_by_index": [{**ref(2, "F1"), "code": "return values.get(1);"}],
        })

    def test_list_requires_decisive_removal_and_lookup(self):
        steps = [
            {**ref(4), "role": "fixed_alternative_list_append"},
            {**ref(5), "role": "fixed_alternative_list_remove_index"},
            {**ref(6), "role": "fixed_alternative_list_get_by_index"},
            {**ref(64, "F1"), "role": "jvm_working_directory"},
        ]
        audit_without_removal = audit(steps, [ref(59), ref(64, "F1"), ref(6)])
        self.assertEqual(audit_without_removal["status"], "MISSING_DECISIVE_CITATIONS")
        remove, lookup = audit_without_removal["operands"][0]["checks"]
        self.assertEqual(remove["expected"], [ref(5)])
        self.assertEqual(remove["cited"], [])
        self.assertEqual(lookup["cited"], [ref(6)])
        self.assertEqual(audit(steps, [ref(59), ref(5), ref(6)])["status"], "CITED")

    def test_map_checks_both_read_and_last_write(self):
        steps = [{**ref(14), "role": "map_put_for_key"}, {**ref(18), "role": "map_get_by_key"}]
        self.assertEqual(audit(steps, [ref(59), ref(18)])["status"], "MISSING_DECISIVE_CITATIONS")
        self.assertEqual(audit(steps, [ref(14), ref(18)])["status"], "CITED")

    def test_branch_role_can_match_any_archived_branch_coordinate(self):
        steps = [
            {**ref(12), "role": "helper_if_true"},
            {**ref(40, "F2"), "role": "switch_case_selected"},
        ]
        result = audit(steps, [ref(59), ref(40, "F2")])
        self.assertEqual(result["status"], "CITED")
        check, = result["operands"][0]["checks"]
        self.assertEqual(check["role"], "branch_decision")
        self.assertEqual(check["cited"], [ref(40, "F2")])

    def test_audit_without_a_supported_proof_does_not_grade_a_verdict(self):
        self.assertEqual(audit([{"role": "static_final_initializer", **ref(8)}], [ref(8)])["status"],
                         "EVIDENCE_GAP")
        self.assertEqual(flow_check("LIKELY_TP", [ref(60)], status="no_candidate_path")["status"],
                         "EVIDENCE_GAP")

    def test_citing_directory_check_requires_both_guard_and_operation(self):
        operand = {"api": {**ref(60), "owner": "java.nio.file.Files", "method": "exists"},
                   "path_operand": {**ref(61), "position": "argument_1"}, "java_value": {
                       "origin": "external_input_in_expression", "directory_check": {
                           "status": "checked_lexical_path_prefix",
                           "references": [{**ref(30), "role": "path_boundary_operand_normalization"},
                                          {**ref(35), "role": "path_boundary_lexical_check"}],
                       },
                   }}
        prompt = {"file_operand_evidence": [operand]}
        response = {"verdict": "LIKELY_FP", "citations": [ref(30), ref(60)]}
        self.assertEqual(check_citations(prompt, response)["status"], "MISSING_DECISIVE_CITATIONS")
        response["citations"] = [ref(35), ref(60)]
        self.assertEqual(check_citations(prompt, response)["status"], "CITED")

    def test_fixed_factory_requires_the_target_return_and_file_operation(self):
        refs = [{**ref(14, "F1"), "role": "factory_return_target"},
                {**ref(20, "F2"), "role": "dispatch_target_method"},
                {**ref(23, "F2"), "role": "helper_return"},
                {**ref(28), "role": "verified_dispatch_return"},
                {**ref(31), "role": "helper_return"}]
        value = {"origin": "configuration_value", "supporting_steps": refs,
                 "resolved_dispatch": {"references": refs}}
        operand = {"api": ref(60), "path_operand": ref(61), "java_value": value}
        prompt = {"file_operand_evidence": [operand]}
        response = {"verdict": "LIKELY_FP", "citations": [ref(14, "F1"), ref(31), ref(60)]}
        result = check_citations(prompt, response)
        self.assertEqual(result["status"], "MISSING_DECISIVE_CITATIONS")
        self.assertEqual([check["role"] for check in result["operands"][0]["checks"]],
                         ["factory_target", "dispatch_return", "file_operation"])
        response["citations"][1] = ref(23, "F2")
        self.assertEqual(check_citations(prompt, response)["status"], "CITED")
        operand["java_value"] = {**value, "origin": "unknown"}
        self.assertEqual(check_citations(prompt, response)["status"], "EVIDENCE_GAP")

    def test_positive_citations_must_support_one_route(self):
        routes = [{"source": ref(10), "steps": [ref(20)]}, {"source": ref(11), "steps": [ref(30)]}]
        result = flow_check("LIKELY_TP", [ref(10), ref(30), ref(60)], routes)
        self.assertEqual(result["status"], "MISSING_DECISIVE_CITATIONS")
        self.assertEqual(flow_check("LIKELY_TP", [ref(10), ref(20), ref(60)], routes)["status"], "CITED")
        self.assertEqual(flow_check("LIKELY_TP", [ref(10), ref(20), ref(50)], routes)["status"],
                         "MISSING_DECISIVE_CITATIONS")
        project = {"operations": [{"paths": routes, "target": {**ref(60), "path_input": "argument_1",
                                    "owner": "java.nio.file.Files", "method": "exists"}}]}
        self.assertEqual(flow_citation_candidates(project), [{
            "basis": "joern_candidate", "input_source": [ref(10)], "dataflow_step": [ref(20)],
            "file_operation": [ref(60)],
        }])

    def test_positive_can_use_a_verified_java_input_branch(self):
        value = {
            "origin": "possible_external_input_in_expression",
            "steps": [{**ref(24), "role": "local_definition"}],
            "request_input_branch": {"input_steps": [
                {**ref(10, "F1"), "role": "http_header_enumeration"},
                {**ref(12), "role": "header_element_from_receiver"},
            ]},
        }
        result = flow_check("LIKELY_TP", [ref(10, "F1"), ref(12), ref(61)],
                            status="all_candidates_conflict_with_java_evidence", value=value)
        self.assertEqual(result["status"], "CITED")
        self.assertEqual(result["operands"][0]["basis"], "verified_java_input")
        self.assertEqual(flow_check("LIKELY_TP", [ref(10, "F1"), ref(24), ref(61)], value=value)["status"],
                         "MISSING_DECISIVE_CITATIONS")

    def test_truncated_route_requires_a_visible_transfer_coordinate(self):
        routes = [{"source": ref(10), "steps": [ref(10)], "omitted_steps": 2}]
        self.assertEqual(flow_check("LIKELY_TP", [ref(10), ref(60)], routes)["status"], "EVIDENCE_GAP")
        direct = [{"source": ref(10), "steps": [ref(10)]}]
        self.assertEqual(flow_check("LIKELY_TP", [ref(10), ref(60)], direct)["status"], "CITED")

    def test_fixed_operand_conflict_requires_all_operands_to_be_verified(self):
        target = {**ref(61), "api_line": 60, "path_input": "argument_1",
                  "owner": "java.io.FileInputStream", "method": "<init>",
                  "java_operand_value": {"origin": "configuration_value"}}
        operation = {"target": target, "status": "all_candidates_conflict_with_java_evidence", "paths": []}
        project = {"operations": [operation], "unverified_operand_count": 0}
        response = {"verdict": "LIKELY_TP", "citations": [ref(60)]}
        self.assertEqual(check_citations({"project_flow": project}, response)["status"], "EVIDENCE_CONFLICT")
        project["unverified_operand_count"] = 1
        self.assertEqual(check_citations({"project_flow": project}, response)["status"], "EVIDENCE_GAP")

    def test_unknown_uses_the_saved_gap_location(self):
        gap = flow_check("UNKNOWN", [ref(42)], status="no_candidate_path")
        self.assertEqual(gap["status"], "MISSING_DECISIVE_CITATIONS")
        check, = gap["operands"][0]["checks"]
        self.assertEqual(check["role"], "missing_link")
        self.assertEqual(check["expected"], [ref(60), ref(61)])
        self.assertEqual(flow_check("UNKNOWN", [ref(61)], status="no_candidate_path")["status"], "CITED")
        unresolved = {"origin": "unknown", "steps": [{**ref(24), "role": "helper_return_unresolved"}]}
        self.assertEqual(flow_check("UNKNOWN", [ref(24)], value=unresolved)["status"], "CITED")
        constructed = {"origin": "possible_external_input_in_expression", "directory_check": {
            "status": "construction_only_in_trace", "references": [ref(28)],
        }}
        result = flow_check("UNKNOWN", [ref(28)], value=constructed)
        self.assertEqual(result["status"], "CITED")
        self.assertIn("giới hạn thư mục", result["operands"][0]["reason"])

    def test_unknown_can_locate_an_operand_pending_joern_binding(self):
        prompt = {
            "project_flow": {"operations": [], "unverified_operand_count": 1},
            "java_evidence": {"same_method_path_use": {"uses": [{
                "operation": {"owner": "java.io.FileInputStream", "method": "<init>", "line": 60},
                "path_input": "argument_1",
            }]}},
        }
        result = check_citations(prompt, {"verdict": "UNKNOWN", "citations": [ref(60)]})
        self.assertEqual(result["status"], "CITED")
        self.assertIn("truy vấn Joern", result["operands"][0]["reason"])

    def test_unknown_can_cite_conditional_http_evidence_without_implying_containment(self):
        value = {"origin": "possible_external_input_in_expression",
                 "request_parameter_route": {"scope": "modeled branch"},
                 "steps": [{**ref(15), "role": "http_parameter_values"},
                           {**ref(17), "role": "http_parameter_array_element"}]}
        result = flow_check("UNKNOWN", [ref(15), ref(17), ref(61)], value=value)
        operand, = result["operands"]
        self.assertEqual(result["status"], "MISSING_DECISIVE_CITATIONS")
        self.assertEqual(operand["basis"], "conditional_java_input")
        self.assertIn("Chưa xác minh giới hạn thư mục", operand["reason"])
        self.assertEqual(flow_check("UNKNOWN", [ref(15), ref(17), ref(60)], value=value)["status"], "CITED")
