"use strict";

document.addEventListener("submit", (event) => {
    if (event.target.matches("[data-delete-run]") && !window.confirm("Chuyển lượt chạy này vào thùng rác cục bộ?")) {
        event.preventDefault();
    }
});

async function sendScanForm(form, data) {
    if (form.getAttribute("aria-busy") === "true") return;
    const button = form.querySelector("button[type=submit]");
    const error = form.querySelector("[data-form-error]");
    form.setAttribute("aria-busy", "true");
    button.disabled = true;
    error.hidden = true;
    try {
        const response = await fetch(form.action, {method: "POST", body: data});
        const body = await response.json().catch(() => ({}));
        if (!response.ok) {
            throw new Error(body.error || "Không gửi được yêu cầu. Tải lại trang và thử lại.");
        }
        location.assign(body.url);
    } catch (failure) {
        error.textContent = failure.message;
        error.hidden = false;
        form.removeAttribute("aria-busy");
        button.disabled = false;
    }
}

const scan = document.querySelector("#scan-new");
if (scan) {
    const directory = scan.querySelector("#java-directory");
    scan.addEventListener("submit", (event) => {
        event.preventDefault();
        const javaFiles = Array.from(directory.files).filter((file) => file.name.endsWith(".java"));
        if (!javaFiles.length) {
            const error = scan.querySelector("[data-form-error]");
            error.textContent = "Thư mục chưa có tệp .java.";
            error.hidden = false;
            return;
        }
        const data = new FormData(scan);
        javaFiles.forEach((file) => data.append("files", file, file.webkitRelativePath));
        sendScanForm(scan, data);
    });
}

const view = document.querySelector("#scan-view");
if (view) {
    function selectableIssues(form, cwe = "") {
        return Array.from(form.querySelectorAll("input[name=issue]:enabled"))
            .filter((issue) => !cwe || issue.closest("tr").dataset.cwe === cwe);
    }

    function updateSelection(form) {
        const count = selectableIssues(form).filter((issue) => issue.checked).length;
        form.querySelector("button[type=submit]").disabled = !count || form.getAttribute("aria-busy") === "true";
        const summary = form.querySelector("[data-selection-count]");
        if (summary) summary.textContent = `Đã chọn ${count} cảnh báo`;
        form.querySelectorAll("[data-select-cwe]").forEach((control) => {
            const group = selectableIssues(form, control.dataset.selectCwe);
            const selected = group.filter((issue) => issue.checked).length;
            control.disabled = group.length === 0;
            control.checked = selected > 0 && selected === group.length;
            control.indeterminate = selected > 0 && selected < group.length;
        });
    }

    async function poll() {
        try {
            const response = await fetch(view.dataset.progressUrl, {cache: "no-store"});
            if (!response.ok) throw new Error("Không tải được tiến độ.");
            const state = await response.json();
            if (view.querySelector('[data-stop-review][aria-busy="true"]')) {
                setTimeout(poll, 2000);
                return;
            }
            const open = new Set(Array.from(view.querySelectorAll("details[open]"),
                (detail) => detail.closest("[data-issue]").dataset.issue));
            view.innerHTML = state.html;
            view.querySelectorAll("details").forEach((detail) => {
                detail.open = open.has(detail.closest("[data-issue]").dataset.issue);
            });
            const form = view.querySelector("[data-scan-review]");
            if (form) updateSelection(form);
            if (state.active) setTimeout(poll, 2000);
        } catch {
            setTimeout(poll, 4000);
        }
    }

    view.addEventListener("change", (event) => {
        const form = event.target.closest("[data-scan-review]");
        if (!form) return;
        const control = event.target;
        if (control.matches("[data-select-cwe]")) {
            selectableIssues(form, control.dataset.selectCwe).forEach((issue) => {
                issue.checked = control.checked;
            });
        }
        updateSelection(form);
    });
    view.addEventListener("submit", async (event) => {
        const stop = event.target.closest("[data-stop-review]");
        if (stop) {
            event.preventDefault();
            await sendScanForm(stop, new FormData(stop));
            return;
        }
        const form = event.target.closest("[data-scan-review]");
        if (!form) return;
        event.preventDefault();
        const selected = new FormData(form);
        if (selected.has("issue")) {
            await sendScanForm(form, selected);
            updateSelection(form);
        }
    });

    const form = view.querySelector("[data-scan-review]");
    if (form) updateSelection(form);
    if (view.querySelector('[data-active="yes"]')) setTimeout(poll, 1500);
}
