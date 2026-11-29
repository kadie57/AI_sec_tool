import unittest

from analyzers.path_traversal.evidence.path_java_explanations import verified_java_explanations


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
