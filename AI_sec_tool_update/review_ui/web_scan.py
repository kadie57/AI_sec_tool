"""Local browser workflow for new SonarQube scans and selected reviews."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import fcntl
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import re
from secrets import compare_digest, token_urlsafe
import shutil
from uuid import uuid4

from flask import Blueprint, abort, current_app, flash, jsonify, redirect, render_template, request, session, url_for
from werkzeug.exceptions import RequestEntityTooLarge

import demo_cli
from common.run_io import redact, save_json
from .benchmark_labels import BENCHMARK_SAMPLE, benchmark_root, juliet_scores, owasp_scores
from .run_data import CATEGORIES, artifact, read_object


PROJECT_ROOT = Path(__file__).resolve().parents[1]
JULIET_DATASET = PROJECT_ROOT / "runs" / "juliet-final-holdout24"
WEB_RUN = re.compile(r"web-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{12}")
REVIEW_ID = re.compile(r"[a-f0-9]{32}")
BENCHMARK_COMMIT = "a452b3aafd232245d0753e54eb243d6651f8ef96"
REVIEW_ACTIVE = {"review_queued", "evidence", "ollama"}
ACTIVE = {"scan_queued", "build", "sonar_setup", "scanner", "sonar_task", "collecting"} | REVIEW_ACTIVE
PHASES = {
    "scan_queued": "Chờ quét", "build": "Sao lưu và biên dịch mã Java",
    "sonar_setup": "Thiết lập project SonarQube",
    "scanner": "Gửi phân tích lên SonarQube", "sonar_task": "Chờ SonarQube xử lý",
    "collecting": "Thu thập cảnh báo SonarQube", "scan_ready": "Đã thu thập cảnh báo",
    "scan_failed": "Lỗi quét", "review_queued": "Chờ thẩm định", "evidence": "Đang dựng bằng chứng",
    "ollama": "Đang chờ phản hồi Qwen", "review_done": "Đã xử lý các cảnh báo đã chọn",
    "review_stopping": "Đang dừng thẩm định", "review_stopped": "Đã dừng thẩm định",
    "review_failed": "Lỗi thẩm định", "interrupted": "Tiến trình bị gián đoạn",
}


def make_build_profiles():
    libraries = filter(None, os.getenv("REVIEW_SCAN_JAVA_CLASSPATH", "").split(os.pathsep))
    java = ["--java-release", os.getenv("REVIEW_SCAN_JAVA_RELEASE", "17")]
    for library in libraries:
        java.extend(("--java-classpath", library))
    profiles = {"java": ("Java", java)}
    benchmark = benchmark_root()
    plan = Path(os.getenv("REVIEW_BENCHMARK_CLASSPATH_PLAN",
                         PROJECT_ROOT / "datasets/owasp/splits/path22-flow-holdout12/plan.json"))
    if benchmark.is_dir() and plan.is_file():
        profiles["owasp"] = ("OWASP BenchmarkJava", ["--java-release", "8", "--classpath-plan", str(plan),
                              "--benchmark-root", str(benchmark), "--benchmark-commit", BENCHMARK_COMMIT])
    jar = JULIET_DATASET / "lib" / "servlet-api.jar"
    manifest = read_object(JULIET_DATASET / "selection.json")
    expected = manifest.get("file_sha256", {}).get("lib/servlet-api.jar")
    if expected and jar.is_file() and sha256(jar.read_bytes()).hexdigest() == expected:
        profiles["juliet"] = ("Juliet Java 1.3", ["--java-release", "8", "--scan-sources", "src/testcases",
                                             "--java-classpath", str(jar)])
    return profiles


def juliet_project_root(source):
    candidates = (source, source.parent) if source.name == "src" else (source,)
    for candidate in candidates:
        cases, support = candidate / "src" / "testcases", candidate / "src" / "testcasesupport"
        if (support / "IO.java").is_file() and any(path.is_dir() for path in cases.glob("CWE*")):
            return candidate
    return None


def resolve_build_profile(source, requested, profiles):
    if requested == "auto":
        files = list(source.rglob("*.java"))
        if juliet_project_root(source):
            requested = "juliet"
        elif files and all(BENCHMARK_SAMPLE.fullmatch(file.relative_to(source).as_posix()) for file in files):
            requested = "owasp"
        else:
            requested = "java"
    if requested not in profiles:
        if requested == "owasp":
            raise ValueError("Backend thiếu thư mục BenchmarkJava hoặc cấu hình thư viện OWASP.")
        if requested == "juliet":
            raise ValueError("Backend thiếu thư viện Servlet đã xác minh của bộ Juliet.")
        raise ValueError("Cấu hình Java không khả dụng.")
    if requested == "juliet" and juliet_project_root(source) is None:
        raise ValueError("Chọn thư mục bộ Juliet hoặc thư mục src chứa cả testcases và testcasesupport.")
    return requested


def form_token():
    if "scan_form_token" not in session:
        session["scan_form_token"] = token_urlsafe()
    return session["scan_form_token"]


def check_form_token(form):
    supplied = form.get("csrf", "")
    expected = session.get("scan_form_token", "")
    if not expected or not compare_digest(expected.encode(), supplied.encode()):
        abort(400, "Phiên biểu mẫu đã hết hạn. Tải lại trang và thử lại.")


def save_upload(files, target):
    root = None
    seen = set()
    for file in files:
        name = file.filename or ""
        path = PurePosixPath(name)
        if (any(ord(c) < 32 or c in "\\:" for c in name) or path.is_absolute() or len(path.parts) < 2
                or any(part in {"", ".", ".."} for part in name.split("/")) or path.suffix != ".java"):
            raise ValueError("Đường dẫn tệp Java không hợp lệ. Hãy chọn lại thư mục dự án.")
        if root is None:
            root = path.parts[0]
        if path.parts[0] != root or path in seen:
            raise ValueError("Hãy chọn một thư mục dự án Java, với mỗi đường dẫn chỉ xuất hiện một lần.")
        seen.add(path)
        destination = target.joinpath(*path.parts)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("xb") as stream:
            file.save(stream)
    if root is None:
        raise ValueError("Thư mục chưa có tệp .java. Hãy chọn thư mục chứa mã Java.")
    return root


def lock_run(directory):
    try:
        handle = (directory / ".worker.lock").open("a")
    except FileNotFoundError:
        return None
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        return None
    return handle


def review_stop_file(directory, review_id):
    return directory / "reviews" / review_id / ".stop"


def web_run(root, name):
    if not WEB_RUN.fullmatch(name):
        return None
    directory = root / name
    if directory.is_symlink() or not directory.is_dir():
        return None
    meta = read_object(artifact(directory, "web-run.json"))
    if meta.get("version") != 1:
        return None
    progress = read_object(artifact(directory, "progress.json"))
    phase = progress.get("phase", "scan_queued")
    if phase in ACTIVE:
        handle = lock_run(directory)
        if handle:
            with handle:
                progress = read_object(artifact(directory, "progress.json")) or progress
            phase = progress.get("phase", phase)
            if phase in ACTIVE:
                progress = {**progress, "phase": "interrupted",
                            "error": "Tiến trình đã dừng. Kết quả đã lưu vẫn có thể xem lại."}
    report = read_object(artifact(directory, "report.json"))
    phase = progress.get("phase")
    review_id = progress.get("review_id")
    can_stop = bool(phase in REVIEW_ACTIVE and isinstance(review_id, str) and REVIEW_ID.fullmatch(review_id))
    stopping = can_stop and review_stop_file(directory, review_id).is_file()
    return {"name": name, "directory": directory, "meta": meta, "report": report, "progress": progress,
            "active": phase in ACTIVE, "can_stop": can_stop, "stopping": stopping}


def live_history(root):
    if not root.is_dir():
        return []
    runs = []
    for p in root.glob("web-*"):
        if run := web_run(root, p.name):
            report, progress = run["report"], run["progress"]
            rows = report.get("by_cwe", {})
            try:
                updated = (artifact(p, "progress.json") or p).stat().st_mtime
            except FileNotFoundError:
                continue
            runs.append({"name": run["name"], "display": run["meta"]["source_name"], "live": True, "cwe": "",
                         "active": run["active"],
                         "categories": [key for key, row in rows.items() if row["findings"]],
                         "saved": sum(row["reviewed"] for row in rows.values()),
                         "total": sum(row["findings"] for row in rows.values()),
                         "done": progress.get("phase") == "review_done" and report.get("state") == "COMPLETED",
                         "updated": updated})
    return runs


def register(app, root):
    routes = Blueprint("scan", __name__, url_prefix="/scans")
    profiles = make_build_profiles()
    benchmark = benchmark_root()
    juliet_dataset = JULIET_DATASET
    default_token = os.getenv("SONAR_TOKEN", "")
    jobs = ThreadPoolExecutor(max_workers=1, thread_name_prefix="security-review")

    def require_run(name):
        run = web_run(root, name)
        if run is None:
            abort(404)
        return run

    def start(directory, handle, phase, work, *, token="", selection=(), review_id=None, stop_requested=None):
        current = phase

        def notify(stage, **fields):
            nonlocal current
            current = stage
            save_json(directory / "progress.json", {"phase": stage, "selection": list(selection),
                                                    "review_id": review_id, **fields})

        def worker():
            with handle:
                try:
                    error = None if stop_requested and stop_requested() else work(notify)
                    if error:
                        notify("scan_failed", failed_phase=current, error=error)
                    else:
                        end = "review_done" if selection else "scan_ready"
                        if stop_requested and stop_requested():
                            report = read_object(directory / "report.json")
                            if any(row["issue_id"] in selection and row["status"] == "pending"
                                   for row in report.get("issues", [])):
                                end = "review_stopped"
                        notify(end)
                except demo_cli.FAILURES as exc:
                    message = redact(str(exc))
                    if token:
                        message = message.replace(token, "REDACTED")
                    notify("review_failed" if selection else "scan_failed", failed_phase=current, error=message)

        try:
            notify(phase)
            jobs.submit(worker)
        except Exception:
            handle.close()
            raise

    @routes.get("/new")
    def new():
        return render_template("scan_new.html", csrf=form_token(), profiles=profiles, has_token=bool(default_token),
                               sonar_url=os.getenv("SONAR_URL", "http://127.0.0.1:9000"))

    @routes.post("")
    def create():
        request.max_content_length = app.config.get("SCAN_UPLOAD_LIMIT", 64 * 1024 * 1024)
        request.max_form_parts = 3004
        try:
            check_form_token(request.form)
        except RequestEntityTooLarge:
            return jsonify(error="Thư mục vượt giới hạn dung lượng hoặc số tệp Java của server."), 413
        token = request.form.get("sonar_token", "").strip() or default_token
        if not token or len(token) > 512:
            return jsonify(error="Hãy nhập SonarQube User token hợp lệ."), 400
        name = f"web-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{uuid4().hex[:12]}"
        directory = root / name
        directory.mkdir(mode=0o700, parents=True)
        upload = directory / "upload"
        try:
            source_name = save_upload(request.files.getlist("files"), upload)
            source = upload / source_name
            profile = resolve_build_profile(source, request.form.get("profile", "auto"), profiles)
            if profile == "juliet":
                source = juliet_project_root(source)
        except (OSError, ValueError) as error:
            shutil.rmtree(directory)
            return jsonify(error=redact(str(error))), 400
        args = demo_cli.cli_parser().parse_args([str(source), "--out", str(directory), *profiles[profile][1]])
        def scan(notify):
            try:
                report = demo_cli.scan_run(args, token, notify=notify, prepared_output=True)
                return report.get("scan_error")
            finally:
                shutil.rmtree(upload)

        handle = lock_run(directory)
        try:
            save_json(directory / "web-run.json", {"version": 1, "source_name": source_name, "profile": profile})
            start(directory, handle, "scan_queued", scan, token=token)
        except Exception:
            handle.close()
            raise
        return jsonify(url=url_for("scan.detail", name=name)), 202

    def view_data(name):
        run = require_run(name)
        report, progress = run["report"], run["progress"]
        if progress.get("phase") == "sonar_task":
            manifest = read_object(artifact(run["directory"], "collection", "manifest.json"))
            report = {**report, "scan": manifest or report.get("scan", {})}
        selection = set(progress.get("selection", []))
        rows = report.get("issues", [])
        statuses = {"reviewed": None, "pending": "Chưa thẩm định", "processing_error": "Lỗi xử lý",
                    "insufficient_evidence": "UNKNOWN"}
        profile_key = run["meta"]["profile"]
        profile = profiles.get(profile_key, (profile_key,))
        if profile_key == "juliet":
            label_name = "Juliet"
            label_score, label_scores_by_cwe, label_verdicts = juliet_scores(report, juliet_dataset)
        else:
            label_name, label_verdicts = "OWASP", {}
            label_score, label_scores_by_cwe = owasp_scores(report, benchmark)
        return dict(run=run, report=report, rows=rows, phase_labels=PHASES, statuses=statuses, build_profile=profile[0],
                    label_score=label_score, label_scores_by_cwe=label_scores_by_cwe,
                    label_name=label_name, label_verdicts=label_verdicts,
                    categories=CATEGORIES, selection=selection, csrf=form_token(),
                    done=sum(row["issue_id"] in selection and row.get("status") != "pending" for row in rows))

    @routes.get("/<name>")
    def detail(name):
        return render_template("scan_run.html", **view_data(name))

    @routes.get("/<name>/progress")
    def progress(name):
        data = view_data(name)
        return jsonify(active=data["run"]["active"], html=render_template("scan_content.html", **data))

    @routes.post("/<name>/review")
    def review_selected(name):
        check_form_token(request.form)
        run = require_run(name)
        directory = run["directory"]
        handle = lock_run(directory)
        if handle is None:
            return jsonify(error="Lượt này đang quét hoặc thẩm định."), 409
        report = read_object(artifact(directory, "report.json"))
        ids = request.form.getlist("issue")
        available = {row["issue_id"] for row in report.get("issues", [])
                     if row["supported"] and row["status"] == "pending"}
        if (report.get("scan", {}).get("state") != "COLLECTED" or not ids or len(ids) != len(set(ids))
                or not set(ids) <= available):
            handle.close()
            return jsonify(error="Chỉ chọn cảnh báo được hỗ trợ và chưa thẩm định của lượt quét này."), 400
        profile = run["meta"]["profile"]
        if profile not in profiles:
            handle.close()
            return jsonify(error="Cấu hình Java của lượt này không còn khả dụng trên backend."), 409
        args = demo_cli.cli_parser().parse_args([str(directory / "sources"), "--out", str(directory), *profiles[profile][1]])
        args.benchmark_commit = report["scan"].get("benchmark_commit")
        batch = directory / "reviews" / uuid4().hex
        stop_requested = review_stop_file(directory, batch.name).is_file

        def review(notify):
            demo_cli.review_selected(args, ids, batch_directory=batch, notify=notify, stop_requested=stop_requested)

        start(directory, handle, "review_queued", review, selection=ids, review_id=batch.name,
              stop_requested=stop_requested)
        return jsonify(url=url_for("scan.detail", name=name)), 202

    @routes.post("/<name>/review/stop")
    def stop_review(name):
        check_form_token(request.form)
        run = require_run(name)
        review_id = run["progress"].get("review_id")
        if not run["can_stop"] or request.form.get("review_id") != review_id:
            return jsonify(error="Lượt thẩm định này đã kết thúc hoặc đã được thay thế."), 409
        marker = review_stop_file(run["directory"], review_id)
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
        return jsonify(url=url_for("scan.detail", name=name)), 202

    @routes.post("/<name>/delete")
    def delete_run(name):
        check_form_token(request.form)
        run = require_run(name)
        directory = run["directory"]
        handle = lock_run(directory)
        if handle is None:
            if not directory.is_dir():
                abort(404)
            abort(409, "Lượt phân tích đang chạy. Hãy dừng lượt thẩm định trước khi xóa.")
        with handle:
            trash = root / ".trash"
            trash.mkdir(mode=0o700, exist_ok=True)
            if trash.is_symlink():
                abort(409, "Thư mục thùng rác không hợp lệ.")
            target = trash / name
            if target.exists() or target.is_symlink():
                abort(409, "Thùng rác đã có một lượt trùng tên.")
            try:
                directory.rename(target)
            except FileNotFoundError:
                abort(404)
        flash("Đã chuyển lượt chạy vào thùng rác cục bộ.", "scan-delete")
        return redirect(url_for("index"), code=303)

    app.register_blueprint(routes)
