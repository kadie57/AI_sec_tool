import unittest

from analyzers.path_traversal.evidence.path_java_explanations import (
    grounded_citation_status, input_route_explanations, verified_java_explanations,
)


def explain(lines, roles, *, origin="configuration_value", verdict="LIKELY_FP"):
    row = {"source": {"file_id": "F0", "lines": lines}, "helpers": []}
    payload = {"file_operand_evidence": [{
        "api": {"file_id": "F0", "line": len(lines), "owner": "java.io.File", "method": "exists"},
        "path_operand": {"file_id": "F0", "line": len(lines), "position": "receiver"},
        "java_value": {"origin": origin, "supporting_steps": [
            {"role": role, "file_id": "F0", "line": line} for role, line in roles
        ]},
    }]}
    return verified_java_explanations(row, payload, verdict)


class PathJavaExplanationTest(unittest.TestCase):
    def test_list_cites_the_value_carried_by_the_read_and_scopes_it_to_the_branch(self):
        lines = [
            'String leaf = "default.jpg";', 'if (name != null) {', 'items.add(name);',
            'items.add("icon.png");', 'items.remove(0);', 'leaf = items.get(0);', '}', 'file.exists();',
        ]
        roles = [(f"fixed_alternative_{role}", line) for role, line in
                 [("list_append", 4), ("list_remove_index", 5), ("list_get_by_index", 6)]]
        proof, = explain(lines, roles)
        self.assertEqual(proof["value"], "icon.png")
        self.assertEqual(proof["index"], 0)
        self.assertEqual(proof["condition"], {"file_id": "F0", "line": 2, "condition": "name != null"})
        self.assertEqual(proof["citations"]["list_append"], "F0:4")
        self.assertNotIn("default.jpg", proof["explanation"])

    def test_map_links_exact_key_to_the_archived_write(self):
        lines = [
            'settings.put("image", "older.jpg");', 'settings.put("image", "final.png");',
            'settings.put("unrelated", input);', 'String leaf = (String) settings.get("image");', 'file.exists();',
        ]
        roles = [("map_put_for_key", 2), ("map_get_by_key", 4)]
        proof, = explain(lines, roles)
        self.assertEqual((proof["key"], proof["value"]), ("image", "final.png"))
        self.assertNotIn("older.jpg", proof["explanation"])
        lines[3] = 'String leaf = (String) settings.get("unrelated");'
        self.assertEqual(explain(lines, roles), [])

    def test_missing_or_ambiguous_facts_do_not_generate_a_value(self):
        lines = ['items.add("one");', 'items.add("two");', 'String leaf = items.get(0);', 'file.exists();']
        roles = [("list_append", 1), ("list_get_by_index", 3)]
        self.assertEqual(explain(lines, roles[1:]), [])
        self.assertEqual(explain(lines, [*roles, ("list_append", 2)]), [])
        self.assertEqual(explain(lines, roles, origin="unknown"), [])
        self.assertEqual(explain(lines, roles, verdict="UNKNOWN"), [])

    def test_fixed_branch_reports_its_scope_without_claiming_directory_containment(self):
        lines = ["switch (index) {", 'case 1: label = "image.txt";', "}", "file.exists();"]
        proof, = explain(lines, [("switch_case_selected", 2)])
        self.assertEqual(proof["kind"], "branch")
        self.assertEqual(proof["citations"], {"branch_decision": "F0:2", "file_operation": "F0:4"})
        self.assertIn("Trên các nhánh đã phân tích", proof["explanation"])
        self.assertIn("Giới hạn thư mục cần được kiểm tra riêng", proof["explanation"])

    def test_conditional_parameter_explanation_requires_source_read_and_actual_operation(self):
        lines = ["String[] values = request.getParameterValues(key);", "String name = values[0];",
                 "File file = new File(name);", "file.exists();"]
        row = {"source": {"file_id": "F0", "lines": lines}, "helpers": []}
        value = {"origin": "possible_external_input_in_expression", "request_parameter_route": {"scope": "modeled"},
                 "steps": [{"file_id": "F0", "line": 1, "role": "http_parameter_values"},
                           {"file_id": "F0", "line": 2, "role": "http_parameter_array_element"}]}
        operation = {"target": {"file_id": "F0", "line": 3, "api_line": 4, "method": "exists",
                                "owner": "java.io.File", "java_operand_value": value},
                     "status": "candidate_paths", "paths": []}
        payload = {"project_flow": {"operations": [operation]}}
        proof, = verified_java_explanations(row, payload, "UNKNOWN")
        self.assertEqual(proof["citations"], {"input_source": "F0:1", "branch_input_value": "F0:2",
                                              "file_operation": "F0:4"})
        self.assertIn("Trên nhánh đọc thành công", proof["explanation"])
        self.assertIn("còn cần xác minh", proof["explanation"])
        value["steps"].pop()
        self.assertEqual(verified_java_explanations(row, payload, "UNKNOWN"), [])

    def test_joern_uses_a_single_candidate_route_and_qualifies_the_claim(self):
        row = {"source": {"file_id": "F0", "lines": [f"statement {i}" for i in range(6)]}, "helpers": []}

        def ref(line):
            return {"file_id": "F0", "line": line}

        target = {**ref(5), "api_line": 6, "method": "exists", "owner": "java.io.File"}
        paths = [{"source": ref(1), "steps": [ref(3)]}, {"source": ref(2), "steps": [ref(4)]}]
        payload = {"project_flow": {"operations": [{"target": target, "paths": paths}]}}
        response = {"verdict": "LIKELY_TP", "citations": [ref(1), ref(4)]}
        proof, = input_route_explanations(row, payload, response)
        self.assertEqual(proof["scope"], "candidate_static_route")
        self.assertEqual(proof["citations"], {"input_source": "F0:1", "dataflow_step": "F0:3",
                                              "file_operation": "F0:6"})
        self.assertIn("đường đi ứng viên", proof["explanation"])
        self.assertIn("cần được đối chiếu riêng", proof["explanation"])

    def test_coverage_requires_each_fixed_operand_to_have_its_own_explanation(self):
        base = {"file_id": "F0", "line": 4}
        first = {"api": base, "path_operand": {**base, "position": "argument_1"}}
        second = {"api": base, "path_operand": {**base, "position": "argument_2"}}
        checks = [{"role": "branch_decision", "expected": [{"file_id": "F0", "line": 2}]}]
        audit = {"operands": [{**operand, "checks": checks} for operand in (first, second)]}
        proofs = [{**first, "citations": {"branch_decision": "F0:2"}}]
        self.assertEqual(grounded_citation_status(audit, proofs, "LIKELY_FP"), "MISSING_DECISIVE_CITATIONS")
        proofs.append({**second, "citations": {"branch_decision": "F0:2"}})
        self.assertEqual(grounded_citation_status(audit, proofs, "LIKELY_FP"), "CITED")
