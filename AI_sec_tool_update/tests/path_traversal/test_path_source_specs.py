import json
import os
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from analyzers.path_traversal.evidence.path_source_specs import (
    LIBRARY_VERSION, added_paths, proposal_endpoints, source_checks, validate_labels,
)
from analyzers.path_traversal.path_llm_experiment import plan
from analyzers.path_traversal.path_project_flow_experiment import export_project_flows
from analyzers.path_traversal.path_source_spec_experiment import batches
from analyzers.path_traversal.prepare_path_evidence import export_evidence
from common.ollama_review import read

from .test_path_baseline import fixture


LIBRARY_CONTROL = """import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Scanner;

class Example {
    void console() {
        Scanner scanner = new Scanner(System.in);
        String name = scanner.nextLine();
        new File(name).exists(); // console
    }
    void memory(String supplied) {
        Scanner scanner = new Scanner(supplied);
        String name = scanner.nextLine();
        new File(name).exists(); // memory
    }
    void fileContent(Path path) throws IOException {
        String name = Files.readString(path);
        new File(name).exists(); // file
    }
    void rebound() {
        Scanner scanner = new Scanner(System.in);
        scanner = new Scanner("report.txt");
        String name = scanner.nextLine();
        new File(name).exists(); // rebound
    }
    void assignedConsole() throws IOException {
        InputStreamReader stream = null;
        BufferedReader reader = null;
        String name = "";
        try {
            stream = new InputStreamReader(System.in);
            reader = new BufferedReader(stream);
            name = reader.readLine();
        } catch (IOException ignored) {}
        new File(name).exists(); // assigned_console
    }
    void assignedFile(String path) throws IOException {
        FileInputStream stream = null;
        InputStreamReader decoded = null;
        BufferedReader reader = null;
        String name = "";
        try {
            stream = new FileInputStream(path);
            decoded = new InputStreamReader(stream);
            reader = new BufferedReader(decoded);
            name = reader.readLine();
        } catch (IOException ignored) {}
        new File(name).exists(); // assigned_file
    }
    void conditional(boolean choose) {
        Scanner scanner = new Scanner(System.in);
        if (choose) scanner = new Scanner("report.txt");
        String name = scanner.nextLine();
        new File(name).exists(); // conditional
    }
    static String helper() throws IOException {
        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
        return reader.readLine();
    }
    void throughHelper() throws IOException {
        String name = helper();
        new File(name).exists(); // helper
    }
}
"""


def library_control_issues():
    return [
        {"key": line.rsplit("// ", 1)[1], "rule": "findsecbugs:PATH_TRAVERSAL_IN",
         "component": "test:Example.java", "line": number, "message": "This API (java/io/File.exists()Z)"}
        for number, line in enumerate(LIBRARY_CONTROL.splitlines(), 1) if "// " in line
    ]


class PathSourceSpecTest(unittest.TestCase):
    def test_source_status_distinguishes_unverified_missing_and_found_routes(self):
        proposals = {"first": {"candidate_id": "missing"}, "second": {"candidate_id": "found"}}
        traces = [{"candidates": [("second", [])]}]
        attached = {"operations": [{"paths": [{"source": {"candidate_id": "found"}}]}]}
        checks = source_checks(["unverified", "missing", "found"], proposals, set(proposals), traces, attached)
        self.assertEqual([case["status"] for case in checks], ["source_unverified", "verified_no_path", "path_found"])
        self.assertEqual([case["joern_source_matched"] for case in checks], [False, True, True])
        self.assertEqual([case["added_as_evidence"] for case in checks], [False, False, True])

    def test_source_labels_must_refer_to_typed_inventory_and_visible_definition(self):
        candidates = {"candidate": {"context": {"call": [{"line": 4}], "definition": [{"line": 12}]}}}
        label = {"id": "candidate", "label": "external_read", "citation": {"section": "definition", "line": 12}}
        self.assertEqual(validate_labels({"labels": [label]}, candidates), {"candidate": label})
        for invalid in (
            [{**label, "id": "invented"}], [label, label], [],
            [{**label, "label": "unknown"}],
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate_labels({"labels": invalid}, candidates)

    def test_missing_source_citation_never_creates_an_endpoint_or_discards_other_labels(self):
        context = {"call": [{"line": 4}], "definition": [{"line": 12}]}
        candidates = {name: {"context": context} for name in ("source", "forward", "fixed")}
        for invalid in (None, {"section": "call", "line": 4}, {"section": "definition", "line": 9}):
            with self.subTest(citation=invalid):
                audit = []
                labels = validate_labels({"labels": [
                    {"id": "source", "label": "external_read", "citation": invalid},
                    {"id": "forward", "label": "forwards_input", "citation": None},
                    {"id": "fixed", "label": "constant", "citation": None},
                ]}, candidates, abstentions=audit)
                self.assertEqual({key: label["label"] for key, label in labels.items()},
                                 {"source": "unknown", "forward": "forwards_input", "fixed": "constant"})
                self.assertEqual([row["id"] for row in audit], ["source"])

    def test_a_proposal_cannot_displace_a_baseline_route_from_another_operand(self):
        base_path = {"source": {}}
        candidate = {"source": {"semantic_status": "qwen_source_candidate"}}
        before = {"operations": [{"paths": []}, {"paths": [base_path]}]}
        after = {"operations": [{"paths": [candidate]}, {"paths": []}]}
        self.assertEqual(added_paths(before, after), 0)
        after["operations"][1]["paths"].append(base_path)
        self.assertEqual(added_paths(before, after), 1)

    @unittest.skipUnless(shutil.which("javac"), "JDK 17 is needed")
    def test_library_mode_binds_console_and_abstains_on_memory_file_and_ambiguous_receiver(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            collection, sources = fixture(root, LIBRARY_CONTROL, library_control_issues())
            base = root / "base/path_evidence.jsonl"
            export_evidence(collection, sources, base.parent)
            image = os.getenv("PATH_CPG_TEST_IMAGE") or "sha256:" + "a" * 64
            inventory_dir = root / "inventory"
            export_project_flows(base, collection, sources, inventory_dir, image,
                                 value_facts=True, inventory_only=True, include_library=True)
            inventory = read(inventory_dir / "source-inventory.json")
            self.assertEqual(inventory["version"], LIBRARY_VERSION)
            candidates = inventory["candidates"]
            expected = {"console": "standard_input", "memory": "in_memory", "file": "file_content",
                        "rebound": "in_memory", "helper": "standard_input", "conditional": "unresolved",
                        "assigned_console": "standard_input", "assigned_file": "file_content"}
            labels = []
            for issue, kind in expected.items():
                keys = [key for key in inventory["by_alert"][issue] if "library" in candidates[key]]
                key, = keys
                candidate = candidates[key]
                library = candidate["library"]
                self.assertEqual(library["origin"], kind)
                labels.append({"id": key, "label": "external_read", "citation": {
                    "section": "call", "line": candidate["line"], "origin_line": library["origin_line"],
                }})
            for key in candidates.keys() - {label["id"] for label in labels}:
                labels.append({"id": key, "label": "unknown", "citation": None})
            validated = validate_labels({"labels": labels}, candidates)
            proposals = proposal_endpoints(inventory, validated)
            self.assertEqual({item["method"] for item in proposals.values()}, {"nextLine", "readLine"})
            self.assertEqual(len(proposals), 3)
            modified = [dict(label, citation={**label["citation"], "origin_line": 999})
                        if label["citation"] else label for label in labels]
            self.assertEqual(proposal_endpoints(inventory, validate_labels({"labels": modified}, candidates)), {})
            for _, request in batches(inventory).values():
                self.assertIn("origin_line", request["system"])

            if os.getenv("PATH_CPG_TEST_IMAGE"):
                archived = root / "archived"
                export_project_flows(base, collection, sources, archived, image, value_facts=True)
                augmented = root / "augmented"
                export_project_flows(base, collection, sources, augmented, image, value_facts=True,
                                     source_experiment=(inventory, validated), comparison_baseline=archived,
                                     include_library=True)
                comparison = read(augmented / "source-comparison.json")
                confirmed = {case["issue_id"] for case in comparison["cases"] if case["added_proposal_paths"]}
                self.assertIn("console", confirmed)
                self.assertLessEqual(confirmed, {"console", "helper", "assigned_console"})

    @unittest.skipUnless(shutil.which("javac"), "JDK 17 is needed")
    def test_typed_proposal_only_adds_a_route_to_an_existing_unresolved_operand(self):
        source = """import java.io.File;
class Example {
    static String readLabel() { return new java.util.Scanner(System.in).nextLine(); }
    void inspect() {
        File file = new File(readLabel());
        file.exists();
    }
    void fixed() {
        String ignored = readLabel();
        new File("report.txt").exists();
    }
}
"""
        issues = [
            {"key": key, "rule": "findsecbugs:PATH_TRAVERSAL_IN", "component": "test:Example.java",
             "line": line, "message": "This API (java/io/File.exists()Z)"}
            for key, line in (("inspect", 6), ("fixed", 10))
        ]
        fake_joern = """PATH_FLOW\tSINK\t0\t1\t1
PATH_FLOW\tSINK\t1\t1\t1
PATH_PROPOSAL\tSOURCE\t0\t1
PATH_PROPOSAL\tSINK\t0\t1\t1
PATH_PROPOSAL\tCOUNT\t0\t1
PATH_PROPOSAL\tNODE\t0\t0\t0\tExample.java\t5\tinspect\tCall
PATH_PROPOSAL\tNODE\t0\t0\t0\tExample.java\t6\tinspect\tIdentifier
PATH_PROPOSAL\tSINK\t1\t1\t1
PATH_PROPOSAL\tCOUNT\t1\t0
"""
        with TemporaryDirectory() as temp:
            root = Path(temp)
            collection, sources = fixture(root, source, issues)
            export_evidence(collection, sources, root / "base")
            base = root / "base/path_evidence.jsonl"
            image = os.getenv("PATH_CPG_TEST_IMAGE") or "sha256:" + "a" * 64
            export_project_flows(base, collection, sources, root / "inventory", image,
                                 value_facts=True, inventory_only=True)
            inventory = read(root / "inventory/source-inventory.json")
            self.assertEqual([item["line"] for item in inventory["candidates"].values()], [5])
            self.assertEqual(inventory["by_alert"]["fixed"], [])
            self.assertTrue(all(item["method"] == "readLabel" for item in inventory["candidates"].values()))
            proposed = {"labels": [
                {"id": key, "label": "external_read", "citation": {"section": "definition", "line": 3}}
                for key in inventory["candidates"]
            ]}
            labels = validate_labels(proposed, inventory["candidates"])
            output = root / "comparison"
            if os.getenv("PATH_CPG_TEST_IMAGE"):
                archived = root / "archived"
                export_project_flows(base, collection, sources, archived, image, value_facts=True)
                export_project_flows(base, collection, sources, output, image, value_facts=True,
                                     source_experiment=(inventory, labels), comparison_baseline=archived)
            else:
                with patch("analyzers.path_traversal.path_project_flow_experiment.run_joern_script",
                           return_value=fake_joern):
                    export_project_flows(base, collection, sources, output, image, value_facts=True,
                                         source_experiment=(inventory, labels))
            comparison = read(output / "source-comparison.json")
            self.assertEqual(comparison["changed_warnings"], 1)
            self.assertEqual(comparison["added_proposal_paths"], 1)
            self.assertEqual(comparison["java_verified_sources"], 1)
            self.assertEqual(comparison["source_status_counts"], {"path_found": 1})
            _, reviews = plan(output / "path_evidence.jsonl")
            payload = json.loads(reviews["inspect"][1]["prompt"])
            target, = payload["project_flow"]["operations"]
            path, = target["paths"]
            self.assertEqual(target["target"]["api_line"], 6)
            self.assertEqual(path["source"]["semantic_status"], "qwen_source_candidate")
            self.assertGreater(len(path["source"]["candidate_id"]), 0)
            self.assertEqual(reviews["fixed"][0]["project_flow"]["operations"][0]["paths"], [])
