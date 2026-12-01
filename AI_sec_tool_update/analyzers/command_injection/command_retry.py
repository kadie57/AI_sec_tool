"""Retry transport timeouts while preserving the saved CWE-78 requests and responses."""

from hashlib import sha256
import json
import re

from common.ollama_review import MODEL, OPTIONS, digest, read, read_results, run_requests, write


READ_TIMEOUT = re.compile(r"\bRead timed out\. \(read timeout=\d+(?:\.\d+)?\)$")


def _timed_out(record):
    error = record.get("error")
    return "ollama_response" not in record and isinstance(error, str) and READ_TIMEOUT.search(error) is not None


def load_saved_run(previous, collected, collection_hashes, analysis_id, reference_hash, planner, version):
    manifest, saved = read_results(previous / "llm")
    evidence_path = previous / "evidence/command_evidence.jsonl"
    raw = evidence_path.read_bytes()
    evidence_manifest = read(evidence_path.parent / "manifest.json")
    source_summary = previous / "summary.json"
    profile = ("model", "options", "analysis_id", "version", "evidence_layout", "prompt_sha256", "schema_sha256",
               "single_line_schema_sha256", "evidence_sha256")
    if (manifest["version"] not in {"command-evidence-v4", "command-evidence-v5", "command-evidence-v6",
                                   "command-evidence-v8", "command-evidence-v9", version}
            or manifest["analysis_id"] != analysis_id
            or manifest["model"] != MODEL or manifest["options"] != OPTIONS or not manifest.get("model_digest")
            or any(manifest.get(key) != evidence_manifest.get(key) for key in profile)
            or manifest["evidence_sha256"] != sha256(raw).hexdigest()
            or evidence_manifest["state"] != "COMPLETED" or evidence_manifest["collection_hashes"] != collection_hashes
            or manifest.get("reference_sha256", reference_hash) != reference_hash
            or (reference_hash and source_summary.exists()
                and read(source_summary).get("reference_sha256") != reference_hash)):
        raise ValueError("Lượt chạy cũ không khớp cấu hình, dữ liệu hoặc nhãn tham chiếu.")

    lines = raw.splitlines()
    rows = {row["alert"]["issue_id"]: row for row in map(json.loads, lines)}
    if (not (len(lines) == len(manifest["cases"]) == len(collected) == evidence_manifest["issue_count"])
            or rows.keys() != collected.keys() or saved.keys() != collected.keys()):
        raise ValueError("Lượt chạy cũ không có cùng bộ cảnh báo Command Injection.")

    layout = manifest.get("evidence_layout", "baseline")
    if layout not in {"baseline", "iris-contextual"}:
        raise ValueError("Chế độ bằng chứng của lượt chạy cũ không được hỗ trợ.")
    planned = planner(rows, layout, show_guidance=manifest["version"] != "command-evidence-v4")
    valid_schema = {manifest["schema_sha256"], manifest.get("single_line_schema_sha256")}
    items, records = {}, {}
    for issue, (index, record) in saved.items():
        row, expected = planned[issue]
        if record is None:
            raise ValueError(f"Thiếu hồ sơ gốc cho cảnh báo {issue}.")
        archive = record["request"]
        if (any(rows[issue][field] != value for field, value in collected[issue].items())
                or index["alert"] != row["alert"] or index["source"] != row["source"]["sha256"]
                or digest(archive["system"]) != manifest["prompt_sha256"]
                or digest(archive["format"]) not in valid_schema
                or {k: v for k, v in archive.items() if k != "system"}
                != {k: v for k, v in expected.items() if k != "system"}):
            raise ValueError(f"Yêu cầu gốc không khớp nguồn hoặc cấu hình cho cảnh báo {issue}.")
        items[issue] = row, archive
        records[issue] = record
    return manifest, evidence_manifest, raw, items, records


def retry_saved_reviews(previous, output, collected, collection_hashes, analysis_id, reference_hash,
                       timeout, *, dry_run, planner, schema, assess, version):
    manifest, evidence_manifest, evidence, items, records = load_saved_run(
        previous, collected, collection_hashes, analysis_id, reference_hash, planner, version)
    pending = {issue: item for issue, item in items.items() if _timed_out(records[issue])}
    if not pending:
        raise ValueError("Lượt này không còn phản hồi timeout để chạy lại.")

    retained = {}
    for issue, record in records.items():
        if issue in pending:
            continue
        if "error" in record:
            retained[issue] = record
        else:
            # The original Ollama response and elapsed time are retained exactly.
            revised = {field: record[field] for field in ("issue_id", "request", "ollama_response", "elapsed_seconds")}
            assess(revised, items[issue][0])
            retained[issue] = revised

    output.mkdir()
    snapshot = output / "evidence"
    snapshot.mkdir()
    (snapshot / "command_evidence.jsonl").write_bytes(evidence)
    write(snapshot / "manifest.json", evidence_manifest)
    attempt = output / "retry-llm"
    extra = {"source": str(previous), "requested_issue_ids": list(pending), "retained": len(retained),
             "mode": "preview" if dry_run else "ollama", "read_timeout_seconds": timeout}
    if reference_hash:
        manifest["reference_sha256"] = reference_hash
    manifest["assessment_version"] = version
    config = {key: value for key, value in manifest.items() if key not in {"mode", "cases", "model_digest", "retry"}}
    print(f"Giữ {len(retained)} hồ sơ, chọn {len(pending)} ca timeout. Lưu tại {output}.", flush=True)

    def assemble():
        completed = {}
        if (attempt / "manifest.json").exists():
            retry_manifest, attempts = read_results(attempt)
            if (retry_manifest["model_digest"] != manifest["model_digest"] or attempts.keys() != pending.keys()
                    or any(index["request_sha256"] != digest(pending[key][1]) for key, (index, _) in attempts.items())):
                raise ValueError("Kết quả chạy lại khác bộ cảnh báo hoặc model đã khóa.")
            completed = {key: record for key, (_, record) in attempts.items() if record is not None}
        extra["attempted_issue_ids"] = list(completed)
        extra["remaining_timeout_issue_ids"] = [key for key in pending if key not in completed or _timed_out(completed[key])]
        results = output / "llm"
        results.mkdir()
        merged = {**records, **retained, **completed}
        for number, issue in enumerate(items, 1):
            write(results / f"case-{number:04d}.json", merged[issue])
        write(results / "manifest.json", {**manifest, "retry": extra})

    try:
        if not dry_run:
            system = next(iter(pending.values()))[1]["system"]
            run_requests(pending, attempt, timeout, config, system, schema, assess,
                         expected_model_digest=manifest["model_digest"])
    finally:
        if dry_run or (attempt / "manifest.json").exists():
            assemble()
    return items, extra
