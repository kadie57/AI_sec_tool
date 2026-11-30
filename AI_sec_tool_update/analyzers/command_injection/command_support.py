"""Read bounded review excerpts from the exact commit used by a BenchmarkJava collection."""

from hashlib import sha256
from pathlib import Path
import re
import subprocess

from common.source_text import mask_java


JAVA_ROOT = "src/main/java/"
RESOURCE_ROOT = "src/main/resources/"
JAVA_PATH = re.compile(r"src/main/java/(?:[A-Za-z0-9_$]+/)+[A-Za-z0-9_$]+\.java")
SCRIPT_PATH = re.compile(r"src/main/resources/[a-zA-Z0-9_.-]+\.(?:sh|bat)")
PROPERTY_PATH = re.compile(r"src/main/resources/[a-zA-Z0-9_.-]+\.properties")
CLASS_PROPERTY = re.compile(r"([A-Za-z_][\w.-]*)\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)", re.ASCII)
RESOURCE_CALL = re.compile(r'\bgetFileFromClasspath\s*\(\s*"([A-Za-z0-9_.-]+\.(?:sh|bat))"\s*,')
POSIX_DYNAMIC_COMMAND = re.compile(r'^\s*(?:eval\s+)?"?\$(?:[A-Za-z_]\w*|\{[A-Za-z_]\w*\})(?=["\s;|&]|$)')
BATCH_DYNAMIC_COMMAND = re.compile(r'^\s*@?%[A-Za-z_]\w*%(?=[\s&|]|$)')
MAX_EXCERPT_LINES = 40
ENV_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
POSIX_VALUE = rf"\$(?:({ENV_NAME})|\{{({ENV_NAME})\}})"
POSIX_EVAL = re.compile(rf'eval (?:{POSIX_VALUE}|"{POSIX_VALUE}")')
POSIX_COMMAND = re.compile(rf'(?:{POSIX_VALUE}|"{POSIX_VALUE}")')
POSIX_DATA = re.compile(rf'echo "{POSIX_VALUE}"')
BATCH_COMMAND = re.compile(rf"@?%({ENV_NAME})%")
BATCH_COPY = re.compile(rf"@?set ({ENV_NAME})=%({ENV_NAME})%", re.IGNORECASE)
LITERAL_ECHO = re.compile(r"@?echo [A-Za-z0-9 _.,:?-]+")
POSIX_SHEBANG = frozenset({"#!/bin/sh", "#!/bin/bash", "#!/usr/bin/env bash", "#!/usr/bin/env sh"})


def one_token_resource(path):
    # Runtime.exec(String) uses StringTokenizer's five default delimiters.
    return bool(path and Path(path).is_absolute() and not re.search(r"[ \t\n\r\f]", path))


def load_support(repo, commit, rows):
    if not re.fullmatch(r"[a-f0-9]{40}", commit or ""):
        raise ValueError("BenchmarkJava phải có commit đầy đủ trong manifest của lượt quét.")

    def git(*args):
        result = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, timeout=60)
        if result.returncode:
            raise ValueError(f"Không đọc được cây BenchmarkJava tại commit {commit}.")
        return result.stdout

    for row in rows.values():
        source = row["source"]
        _, separator, suffix = source["path"].partition(JAVA_ROOT)
        relative = JAVA_ROOT + suffix
        if not separator or not JAVA_PATH.fullmatch(relative):
            raise ValueError(f"Không tìm được đường dẫn Java trong commit: {source['path']}")
        if sha256(git("show", f"{commit}:{relative}")).hexdigest() != source["sha256"]:
            raise ValueError(f"Mã nguồn đã quét khác commit BenchmarkJava: {relative}")

    names = git("ls-tree", "-rz", "--name-only", commit, "--", JAVA_ROOT, RESOURCE_ROOT)
    sources = {}
    for path in names.decode("utf-8").split("\0"):
        java = JAVA_PATH.fullmatch(path) and "testcode" not in Path(path).parts
        property_file = PROPERTY_PATH.fullmatch(path)
        resource = SCRIPT_PATH.fullmatch(path) or property_file
        if not java and not resource:
            continue
        raw = git("show", f"{commit}:{path}")
        if resource and (len(raw) > 4096 or (property_file and not raw.isascii())):
            continue
        body = raw.decode("utf-8")
        lines = (mask_java(body) if java else body).splitlines()
        record = {"path": path, "sha256": sha256(raw).hexdigest(), "lines": lines, "java": bool(java)}
        if SCRIPT_PATH.fullmatch(path):
            checkout = repo.absolute() / path
            if checkout.is_file() and checkout.read_bytes() == raw:
                record["launch_path"] = str(checkout)
        sources[path] = record
    return sources


def stage_support(sources, directory):
    paths = []
    for name, source in sources.items():
        if source["java"]:
            path = directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("\n".join(source["lines"]) + "\n", encoding="utf-8")
            paths.append(name)
    return paths


def stage_factory_properties(sources, output):
    records = []
    for name, source in sources.items():
        if not PROPERTY_PATH.fullmatch(name):
            continue
        entries = {}
        for number, raw in enumerate(source["lines"], 1):
            line = raw.strip()
            if not line or line.startswith(("#", "!")):
                continue
            match = CLASS_PROPERTY.fullmatch(line)
            if match is None or match[1] in entries:
                break
            entries[match[1]] = (match[2], number)
        else:
            records.extend(f"{Path(name).name}\t{key}\t{value}\t{name}\t{number}\n"
                           for key, (value, number) in entries.items())
    output.write_text("".join(records), encoding="utf-8")


def select_support(anchor, sources):
    ranges = {}
    resource_links = []
    for method in anchor.get("support_methods", []):
        name, first, last = method["path"], method["start_line"], method["end_line"]
        source = sources[name]
        if last - first + 1 > MAX_EXCERPT_LINES:
            continue
        ranges.setdefault(name, set()).update(range(first, last + 1))
        excerpt = "\n".join(source["lines"][first-1:last])
        for resource in RESOURCE_CALL.finditer(excerpt):
            path = RESOURCE_ROOT + resource[1]
            if path not in sources or not sources[path]["lines"]:
                continue
            line = first + excerpt.count("\n", 0, resource.start())
            ranges.setdefault(path, set()).update(range(1, min(len(sources[path]["lines"]), MAX_EXCERPT_LINES) + 1))
            link = (name, line, path)
            if link not in resource_links:
                resource_links.append(link)

    # Retain lines for any resolved trace crossing a helper that was too long to include whole.
    for value in anchor.get("command_values", []):
        for path in value.get("program_resources", []):
            ranges.setdefault(path, set()).update(range(1, min(len(sources[path]["lines"]), MAX_EXCERPT_LINES) + 1))
        for ref in (*value.get("support_sources", []), *value.get("support_steps", [])):
            ranges.setdefault(ref["path"], set()).add(ref["line"])

    helpers = []
    for index, (name, included) in enumerate(sorted(ranges.items()), 1):
        if not included:
            continue
        source = sources[name]
        size = max(included)
        lines = [source["lines"][line-1] if line in included else "" for line in range(1, size + 1)]
        helpers.append({"file_id": f"F{index}", "path": name, "sha256": source["sha256"], "lines": lines})
    return helpers, resource_links


def resource_consumer_candidates(helper):
    pattern = BATCH_DYNAMIC_COMMAND if helper["path"].endswith(".bat") else POSIX_DYNAMIC_COMMAND
    return [{"file_id": helper["file_id"], "line": number}
            for number, line in enumerate(helper["lines"], 1) if pattern.match(line)]


def child_environment_uses(helper):
    """Recognize environment reads in a bounded, straight-line prefix of a pinned script."""
    batch = helper["path"].endswith(".bat")
    if not batch and (not helper["lines"] or helper["lines"][0].strip() not in POSIX_SHEBANG):
        return []
    overwritten = set()
    uses = []
    patterns = ((BATCH_COMMAND, "interpreter_text"),) if batch else (
        (POSIX_EVAL, "interpreter_text"), (POSIX_COMMAND, "program_selection"), (POSIX_DATA, "data_only"),
    )
    for number, raw in enumerate(helper["lines"], 1):
        text = raw.strip()
        if not text or (not batch and text.startswith("#")) or LITERAL_ECHO.fullmatch(text):
            continue
        if batch and (assignment := BATCH_COPY.fullmatch(text)):
            overwritten.add(assignment[1].upper())
            continue
        matched = False
        for pattern, effect in patterns:
            match = pattern.fullmatch(text)
            if match is None:
                continue
            name = next(part for part in match.groups() if part)
            name = name.upper() if batch else name
            if name not in overwritten:
                uses.append({"name": name, "effect": effect,
                             "reference": {"file_id": helper["file_id"], "line": number}})
            matched = True
            break
        if not matched:
            break
        if effect != "data_only":
            break
    return uses


def bind_child_environment(control, program_ids, resources, helpers):
    if not control:
        return []
    bindings = []
    for resource in resources:
        file_id = resource["resource_file_id"]
        if file_id not in program_ids:
            continue
        helper = helpers[file_id]
        wanted = control.upper() if helper["path"].endswith(".bat") else control
        for use in child_environment_uses(helper):
            if wanted in {"*", use["name"]}:
                bindings.append({**use, "resource_file_id": file_id, "program_lookup": resource["reference"]})
    return bindings
