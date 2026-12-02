"use strict";

async function sendScanForm(form, data) {
    const button = form.querySelector("button[type=submit]");
    const error = form.querySelector("[data-form-error]");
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
    function updateReviewButton(form) {
        form.querySelector("button[type=submit]").disabled = !form.querySelector("input[name=issue]:checked:enabled");
    }

    async function poll() {
        try {
            const response = await fetch(view.dataset.progressUrl, {cache: "no-store"});
            if (!response.ok) throw new Error("Không tải được tiến độ.");
            const state = await response.json();
            const open = new Set(Array.from(view.querySelectorAll("details[open]"),
                (detail) => detail.closest("[data-issue]").dataset.issue));
            view.innerHTML = state.html;
            view.querySelectorAll("details").forEach((detail) => {
                detail.open = open.has(detail.closest("[data-issue]").dataset.issue);
            });
            if (state.active) setTimeout(poll, 2000);
        } catch {
            setTimeout(poll, 4000);
        }
    }

    view.addEventListener("change", (event) => {
        const form = event.target.closest("[data-scan-review]");
        if (form) updateReviewButton(form);
    });
    view.addEventListener("submit", (event) => {
        const form = event.target.closest("[data-scan-review]");
        if (!form) return;
        event.preventDefault();
        const selected = new FormData(form);
        if (selected.has("issue")) sendScanForm(form, selected);
    });

    const form = view.querySelector("[data-scan-review]");
    if (form) updateReviewButton(form);
    if (view.querySelector('[data-active="yes"]')) setTimeout(poll, 1500);
}
