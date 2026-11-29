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
RESOURCE_CALL = re.compile(r'\bgetFileFromClasspath\s*\(\s*"([A-Za-z0-9_.-]+\.(?:sh|bat))"\s*,')
POSIX_DYNAMIC_COMMAND = re.compile(r'^\s*(?:eval\s+)?"?\$(?:[A-Za-z_]\w*|\{[A-Za-z_]\w*\})(?=["\s;|&]|$)')
BATCH_DYNAMIC_COMMAND = re.compile(r'^\s*@?%[A-Za-z_]\w*%(?=[\s&|]|$)')
MAX_EXCERPT_LINES = 40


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
        script = SCRIPT_PATH.fullmatch(path)
        if not java and not script:
            continue
        raw = git("show", f"{commit}:{path}")
        if script and len(raw) > 4096:
            continue
        body = raw.decode("utf-8")
        lines = (mask_java(body) if java else body).splitlines()
        sources[path] = {"path": path, "sha256": sha256(raw).hexdigest(), "lines": lines, "java": bool(java)}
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
            if path not in sources:
                continue
            line = first + excerpt.count("\n", 0, resource.start())
            ranges.setdefault(path, set()).update(range(1, min(len(sources[path]["lines"]), MAX_EXCERPT_LINES) + 1))
            link = (name, line, path)
            if link not in resource_links:
                resource_links.append(link)

    # Retain lines for any resolved trace crossing a helper that was too long to include whole.
    for value in anchor.get("command_values", []):
        for ref in (*value.get("support_sources", []), *value.get("support_steps", [])):
            ranges.setdefault(ref["path"], set()).add(ref["line"])

    helpers = []
    for index, (name, included) in enumerate(sorted(ranges.items()), 1):
        source = sources[name]
        size = max(included)
        lines = [source["lines"][line-1] if line in included else "" for line in range(1, size + 1)]
        helpers.append({"file_id": f"F{index}", "path": name, "sha256": source["sha256"], "lines": lines})
    return helpers, resource_links


def resource_consumer_candidates(helper):
    pattern = BATCH_DYNAMIC_COMMAND if helper["path"].endswith(".bat") else POSIX_DYNAMIC_COMMAND
    return [{"file_id": helper["file_id"], "line": number}
            for number, line in enumerate(helper["lines"], 1) if pattern.match(line)]
