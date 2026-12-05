"""Prepare a frozen Juliet Java 1.3 subset for static warning assessment."""

import argparse
import csv
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from common.source_text import TOKENS


ROOT = Path(__file__).resolve().parents[3]
ARCHIVE_SHA256 = "d985f4177c2bcd7b03455a05c1c8f2e755f55c9eb250accd052f05f877347e60"
SUITE_URL = "https://samate.nist.gov/SARD/test-suites/111"
FAMILIES = {
    23: ("getParameter_Servlet", "PropertiesFile"),
    36: ("getQueryString_Servlet", "Property"),
    78: ("getParameter_Servlet", "getCookies_Servlet", "getQueryString_Servlet", "Environment"),
    89: ("getParameter_Servlet_prepareStatement", "getCookies_Servlet_executeQuery",
         "getQueryString_Servlet_prepareStatement", "Property_executeQuery"),
}
SUPPORT = ("AbstractTestCase", "AbstractTestCaseBase", "AbstractTestCaseServlet", "AbstractTestCaseServletBase", "IO")
REFERENCE_FIELDS = ("case_id", "official_cwe", "evaluation_cwe", "source_family", "flow_variant",
                    "path", "method", "original_method", "real_vulnerability", "primary_line", "match_lines")
LABEL_NAMES = ("bad", "good", "badSink", "goodG2B", "goodG2BSink", "goodB2G", "goodB2GSink")
ALIASES = {name: "site_" + sha256(f"juliet24:{name}".encode()).hexdigest()[:10] for name in LABEL_NAMES}
LABEL_IDENTIFIERS = re.compile(r"\b(?:" + "|".join(LABEL_NAMES) + r")\b")
JAVA_PARTS = re.compile(TOKENS.pattern + r"|[A-Za-z_$][A-Za-z0-9_$]*", re.S)


def digest(contents):
    return sha256(contents).hexdigest()


def neutral_source(raw, *, support=False):
    def rewrite(item):
        token = item[0]
        if token.startswith(("//", "/*")):
            return re.sub(r"[^\r\n]", " ", token)
        if token.startswith(('"', "'")):
            if LABEL_IDENTIFIERS.search(token):
                if not support or not re.match(r'"(?:<br>)?(?:Completed|Caught )', token):
                    raise ValueError("Gặp nhãn trong chuỗi chức năng của mã Juliet.")
                return LABEL_IDENTIFIERS.sub(lambda name: ALIASES[name[0]], token)
            return token
        return ALIASES.get(token, token)

    source = raw.decode("utf-8")
    normalized = JAVA_PARTS.sub(rewrite, source)
    if normalized.count("\n") != source.count("\n") or normalized.count("\r") != source.count("\r"):
        raise ValueError("Chuẩn hóa làm thay đổi số dòng.")
    return normalized.encode("utf-8")


def previous_families():
    path_pattern = re.compile(r"CWE(23|36|78|89)_\w+?__(\w+)_\d{2}[a-z]?\.java")
    previous = {cwe: set() for cwe in FAMILIES}
    roots = (ROOT / "datasets/juliet/sources", ROOT / "runs/juliet-cwe89-pilot-20261124",
             ROOT / "runs/juliet-cwe89-holdout-20261124", ROOT / "runs/juliet-cwe89-sonarqube-20261124",
             ROOT / "runs/juliet-path-library-pilot", ROOT / "runs/juliet-path-library-ab-v1",
             ROOT / "runs/juliet-path-library-ab-v2-20261201")
    for root in roots:
        for path in root.rglob("CWE*.java"):
            if match := path_pattern.fullmatch(path.name):
                previous[int(match[1])].add(match[2])
    return previous


def suite_entries(archive):
    names = {PurePosixPath(path).name: path for path in archive.namelist()
             if path.startswith("Java/src/testcases/") and path.endswith(".java")
             and re.match(r"CWE(?:23|36|78|89)_", PurePosixPath(path).name)}
    for cwe, families in FAMILIES.items():
        for family in families:
            for variant in ("01", "51"):
                names_for_case = [path for name, path in names.items()
                                  if name.startswith(f"CWE{cwe}_") and re.fullmatch(
                                      rf".*__{re.escape(family)}_{variant}[ab]?\.java", name)]
                expected = ["01"] if variant == "01" else ["51a", "51b"]
                if sorted(PurePosixPath(path).stem.rsplit("_", 1)[1] for path in names_for_case) != expected:
                    raise ValueError(f"Không tìm được đủ tệp cho CWE-{cwe}, {family}, {variant}.")
                yield cwe, family, variant, sorted(names_for_case)


def selected_manifest(archive, selected):
    # Original distribution contains unrelated malformed XML entries. Parse and verify each selected record.
    selected_names = {PurePosixPath(path).name for path in selected}
    selected_blocks = []
    for block in re.findall(rb"<testcase>\s*.*?</testcase>", archive.read("Java/manifest.xml"), re.DOTALL):
        paths = {PurePosixPath(path.decode()).name for path in re.findall(rb'<file\s+path="([^"]+)"', block)}
        if paths & selected_names:
            selected_blocks.append(ET.fromstring(block))
    return selected_blocks


def methods(source):
    # This parser is scoped to the fixed Juliet templates. Mask comments and literals while preserving line numbers.
    def mask(item):
        blank = re.sub(r"[^\r\n]", " ", item[0])
        return "x" + blank[1:] if item[0][0] in {'"', "'"} else blank

    masked = TOKENS.sub(mask, source)
    signatures = re.finditer(r"\bvoid\s+(bad(?:Sink)?|goodG2B(?:Sink)?|goodB2G(?:Sink)?)"
                             r"\s*\([^{}]*\)[^{};]*\{", masked)
    for signature in signatures:
        start = signature.end()
        depth = 1
        for brace in re.finditer(r"[{}]", masked[start:]):
            depth += 1 if brace[0] == "{" else -1
            if depth == 0:
                yield signature[1], start, masked[start:start + brace.start()]
                break
        else:
            raise ValueError(f"Không tìm được dấu đóng thân phương thức {signature[1]}.")


def reference_sites(contents, cwe, family, variant, relative, case_id):
    source = contents.decode("utf-8")
    for name, offset, body in methods(source):
        if cwe == 89:
            api = "prepareStatement" if name.startswith("goodB2G") else family.rsplit("_", 1)[1]
            accesses = list(re.finditer(rf"\.\s*{api}\s*\(\s*(?=[^\s)])", body))
        elif cwe == 78:
            accesses = list(re.finditer(r"\.\s*exec\s*\(", body))
        else:
            constructor = re.search(r"\bnew\s+File\s*\(", body)
            accesses = [] if constructor is None else [
                constructor, *(match for match in re.finditer(r"\.\s*exists\s*\(|\bnew\s+FileInputStream\s*\(", body)
                               if match.start() > constructor.start()),
            ]
        if len(accesses) != (3 if cwe in {23, 36} else 1):
            raise ValueError(f"Không xác nhận được điểm tham chiếu trong {relative} tại {name}.")
        lines = [1 + source.count("\n", 0, offset + match.start()) for match in accesses]
        yield {"case_id": case_id, "official_cwe": f"CWE-{cwe}",
               "evaluation_cwe": f"CWE-{22 if cwe in {23, 36} else cwe}",
               "source_family": family, "flow_variant": variant, "path": relative, "method": ALIASES[name],
               "original_method": name,
               "real_vulnerability": "true" if name.startswith("bad") else "false",
               "primary_line": lines[0], "match_lines": ";".join(map(str, lines))}


def prepare(archive_path, out):
    if digest(archive_path.read_bytes()) != ARCHIVE_SHA256:
        raise ValueError("SHA-256 của tệp ZIP khác bản Juliet Java 1.3 do NIST công bố.")
    if out.exists():
        raise FileExistsError(out)
    prior = previous_families()
    for cwe, families in FAMILIES.items():
        if set(families) & prior[cwe]:
            raise ValueError(f"CWE-{cwe} bị trùng họ mẫu với các lượt trước.")
    out.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=out.parent, prefix=".juliet-preflight-") as temporary, ZipFile(archive_path) as archive:
        temp = Path(temporary)
        staged = temp / "holdout"
        staged.mkdir()
        rows, cases, hashes, archive_hashes = [], [], {}, {}

        def stage(member, relative, *, support=False):
            raw = archive.read(member)
            path = staged / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            normalized = neutral_source(raw, support=support) if relative.endswith(".java") else raw
            path.write_bytes(normalized)
            archive_hashes[relative] = digest(raw)
            hashes[relative] = digest(normalized)
            return raw

        entries = list(suite_entries(archive))
        blocks = selected_manifest(archive, {path for _, _, _, paths in entries for path in paths})
        reference = ET.Element("container")
        reference.extend(blocks)
        ET.ElementTree(reference).write(staged / "reference-fragments.xml", encoding="utf-8", xml_declaration=True)
        source_files = {PurePosixPath(file.attrib["path"]).name for block in blocks for file in block.findall("file")
                        if file.attrib["path"].endswith(".java")}
        if len(blocks) != 24 or source_files != {PurePosixPath(path).name for _, _, _, paths in entries for path in paths}:
            raise ValueError("Các bản ghi tham chiếu NIST chưa phủ đủ 24 ca đã chọn.")
        for cwe, family, variant, paths in entries:
            case_id = PurePosixPath(paths[0]).stem.removesuffix("a") if variant == "51" else PurePosixPath(paths[0]).stem
            cases.append({"case_id": case_id, "official_cwe": f"CWE-{cwe}", "source_family": family,
                          "flow_variant": variant, "archive_paths": paths})
            for member in paths:
                relative = member.removeprefix("Java/")
                raw = stage(member, relative)
                if relative.endswith(("_01.java", "_51b.java")):
                    sites = list(reference_sites(raw, cwe, family, variant, relative, case_id))
                    if len(sites) != (3 if cwe == 89 else 2) or sum(
                        row["real_vulnerability"] == "true" for row in sites
                    ) != 1:
                        raise ValueError(f"Số điểm tham chiếu lệch dự kiến trong {relative}.")
                    rows.extend(sites)
        for name in SUPPORT:
            relative = f"src/testcasesupport/{name}.java"
            stage(f"Java/{relative}", relative, support=True)
        for name in ("servlet-api.jar", "servlet-api.jar-LICENSE.txt", "servlet-api.jar-info.txt"):
            stage(f"Java/lib/{name}", f"lib/{name}")
        labels = staged / "reference_labels.csv"
        with labels.open("w", encoding="utf-8", newline="") as fp:
            writer = csv.DictWriter(fp, fieldnames=REFERENCE_FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        classes = temp / "classes"
        classes.mkdir()
        sources = sorted(path for path in hashes if path.endswith(".java"))
        build = subprocess.run(["javac", "--release", "8", "-proc:none", "-encoding", "UTF-8",
                                "-cp", "lib/servlet-api.jar", "-d", str(classes), *sources],
                               cwd=staged, capture_output=True, text=True, timeout=60)
        (staged / "javac-preflight.log").write_text(build.stdout + build.stderr, encoding="utf-8")
        if build.returncode:
            raise ValueError("Kiểm tra biên dịch thất bại:\n" + build.stderr)
        manifest = {"suite": "NIST SARD 111, Juliet Java 1.3", "source": SUITE_URL,
                    "archive_sha256": ARCHIVE_SHA256, "cases": cases,
                    "prior_families_excluded": {str(cwe): sorted(families) for cwe, families in prior.items()},
                    "source_normalization": {"method_aliases": ALIASES, "comments": "blanked",
                                             "line_numbers_preserved": True},
                    "archive_file_sha256": dict(sorted(archive_hashes.items())),
                    "file_sha256": dict(sorted(hashes.items())), "reference_sha256": digest(labels.read_bytes()),
                    "official_fragments_sha256": digest((staged / "reference-fragments.xml").read_bytes()),
                    "preflight": {"java_release": 8, "source_files": len(sources), "compiled": True}}
        (staged / "selection.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        staged.rename(out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("out", type=Path)
    arguments = parser.parse_args()
    prepare(arguments.archive.resolve(), arguments.out.resolve())
