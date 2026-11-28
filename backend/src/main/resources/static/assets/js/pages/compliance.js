/**
 * pages/compliance.js - NIST CSF 2.0 Educational Checklist
 */
import { apiFetch } from "../api.js";
import { getCurrentUser } from "../auth.js";

function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
}

const STATUS_OPTIONS = ["NOT_ASSESSED", "NOT_IMPLEMENTED", "PARTIAL", "IMPLEMENTED"];

function statusBadgeClass(status) {
    switch (status) {
        case "IMPLEMENTED": return "badge bg-success";
        case "PARTIAL": return "badge bg-warning text-dark";
        case "NOT_IMPLEMENTED": return "badge bg-danger";
        default: return "badge bg-secondary";
    }
}

export async function renderCompliance(container) {
    container.innerHTML = "";
    const user = getCurrentUser();
    const isAdmin = user && user.role === "ADMIN";

    const header = el("div", "d-flex justify-content-between align-items-center mb-3");
    header.appendChild(el("h2", "h4 mb-0", "NIST CSF 2.0 Compliance Checklist"));
    container.appendChild(header);

    const banner = el("div", "alert alert-info py-2",
        "Educational checklist aligned with NIST Cybersecurity Framework 2.0 (2024) — not a formal certification or compliance audit.");
    container.appendChild(banner);

    const summaryContainer = el("div", "mb-4");
    const controlsContainer = el("div", "mb-4");
    const gapsContainer = el("div", "mb-4");
    container.appendChild(summaryContainer);
    container.appendChild(controlsContainer);
    container.appendChild(gapsContainer);

    async function loadAll() {
        summaryContainer.innerHTML = "<div class='text-muted'>Loading summary...</div>";
        controlsContainer.innerHTML = "";
        gapsContainer.innerHTML = "";

        try {
            const [summary, grouped] = await Promise.all([
                apiFetch("/api/compliance/summary"),
                apiFetch("/api/compliance/controls")
            ]);

            renderSummary(summary);
            renderControls(grouped);
            renderGaps(summary.gaps || []);
        } catch (err) {
            summaryContainer.innerHTML = "";
            summaryContainer.appendChild(el("div", "alert alert-danger", `Failed to load compliance data: ${err.message}`));
        }
    }

    function renderSummary(s) {
        summaryContainer.innerHTML = "";
        const card = el("div", "card shadow-sm");
        const body = el("div", "card-body");

        const top = el("div", "d-flex justify-content-between align-items-center mb-2");
        top.appendChild(el("h5", "card-title mb-0", `Overall Completion: ${s.completionPercent}%`));
        top.appendChild(el("span", "text-muted small",
            `Implemented: ${s.implemented} | Partial: ${s.partial} | Not Implemented: ${s.notImplemented} | Not Assessed: ${s.notAssessed} (Total: ${s.totalControls})`));
        body.appendChild(top);

        const progWrap = el("div", "progress mb-3");
        progWrap.style.height = "18px";
        const progBar = el("div", "progress-bar bg-primary");
        progBar.style.width = `${s.completionPercent}%`;
        progBar.textContent = `${s.completionPercent}%`;
        progWrap.appendChild(progBar);
        body.appendChild(progWrap);

        const fnRow = el("div", "row g-2");
        (s.byFunction || []).forEach(fn => {
            const col = el("div", "col-md-4 col-lg-2");
            const box = el("div", "border rounded p-2 text-center bg-light");
            box.appendChild(el("div", "fw-bold small", `${fn.functionCode} - ${fn.functionName}`));
            box.appendChild(el("div", "fs-5 fw-semibold text-primary", `${fn.completionPercent}%`));
            box.appendChild(el("div", "text-muted small", `${fn.totalControls} controls`));
            col.appendChild(box);
            fnRow.appendChild(col);
        });
        body.appendChild(fnRow);
        card.appendChild(body);
        summaryContainer.appendChild(card);
    }

    function renderControls(grouped) {
        controlsContainer.innerHTML = "";
        Object.entries(grouped).forEach(([fnCode, list]) => {
            if (!list || list.length === 0) return;
            const card = el("div", "card mb-3 shadow-sm");
            const headerDiv = el("div", "card-header fw-semibold bg-white",
                `${fnCode} — ${list[0].functionName} (${list.length})`);
            card.appendChild(headerDiv);

            const tblWrap = el("div", "table-responsive");
            const table = el("table", "table table-sm table-hover mb-0 align-middle");
            const thead = el("thead", "table-light");
            const hr = el("tr");
            ["Code", "Category", "Description", "Status", "Evidence / Notes", ...(isAdmin ? ["Action"] : [])]
                .forEach(h => hr.appendChild(el("th", "", h)));
            thead.appendChild(hr);
            table.appendChild(thead);

            const tbody = el("tbody");
            list.forEach(ctrl => {
                const tr = el("tr");
                tr.appendChild(el("td", "fw-semibold text-nowrap", ctrl.code));
                tr.appendChild(el("td", "fw-semibold", ctrl.categoryName));
                tr.appendChild(el("td", "small", ctrl.description));

                const statusTd = el("td");
                if (isAdmin) {
                    const sel = el("select", "form-select form-select-sm");
                    STATUS_OPTIONS.forEach(opt => {
                        const o = el("option", "", opt);
                        o.value = opt;
                        if (opt === ctrl.status) o.selected = true;
                        sel.appendChild(o);
                    });
                    sel.dataset.ctrlId = ctrl.id;
                    statusTd.appendChild(sel);
                } else {
                    statusTd.appendChild(el("span", statusBadgeClass(ctrl.status), ctrl.status));
                }
                tr.appendChild(statusTd);

                const evTd = el("td", "small");
                if (isAdmin) {
                    const evInput = el("input", "form-control form-control-sm mb-1");
                    evInput.type = "text";
                    evInput.placeholder = "Evidence (<=1000 chars)";
                    evInput.value = ctrl.evidence || "";
                    const notesInput = el("input", "form-control form-control-sm");
                    notesInput.type = "text";
                    notesInput.placeholder = "Notes (<=1000 chars)";
                    notesInput.value = ctrl.notes || "";
                    evTd.appendChild(evInput);
                    evTd.appendChild(notesInput);

                    const actTd = el("td");
                    const saveBtn = el("button", "btn btn-sm btn-outline-primary", "Save");
                    saveBtn.addEventListener("click", async () => {
                        saveBtn.disabled = true;
                        try {
                            const sel = statusTd.querySelector("select");
                            await apiFetch(`/api/compliance/controls/${ctrl.id}`, {
                                method: "PUT",
                                body: JSON.stringify({
                                    status: sel.value,
                                    evidence: evInput.value,
                                    notes: notesInput.value
                                })
                            });
                            await loadAll();
                        } catch (e) {
                            alert(`Update failed: ${e.message}`);
                        } finally {
                            saveBtn.disabled = false;
                        }
                    });
                    actTd.appendChild(saveBtn);
                    tr.appendChild(evTd);
                    tr.appendChild(actTd);
                } else {
                    evTd.textContent = [ctrl.evidence, ctrl.notes].filter(Boolean).join(" | ") || "—";
                    tr.appendChild(evTd);
                }

                tbody.appendChild(tr);
            });

            table.appendChild(tbody);
            tblWrap.appendChild(table);
            card.appendChild(tblWrap);
            controlsContainer.appendChild(card);
        });
    }

    function renderGaps(gaps) {
        gapsContainer.innerHTML = "";
        const card = el("div", "card shadow-sm");
        card.appendChild(el("div", "card-header fw-semibold bg-white", `Open Gaps (${gaps.length})`));
        const body = el("div", "card-body p-0");
        if (gaps.length === 0) {
            body.appendChild(el("div", "p-3 text-success", "All 22 controls are marked IMPLEMENTED."));
        } else {
            const ul = el("ul", "list-group list-group-flush");
            gaps.forEach(g => {
                const li = el("li", "list-group-item");
                const top = el("div", "d-flex justify-content-between align-items-center");
                top.appendChild(el("span", "fw-semibold", `${g.code} — ${g.categoryName}`));
                top.appendChild(el("span", statusBadgeClass(g.status), g.status));
                li.appendChild(top);
                li.appendChild(el("div", "small text-muted mt-1", `Recommended: ${g.recommendedAction}`));
                ul.appendChild(li);
            });
            body.appendChild(ul);
        }
        card.appendChild(body);
        gapsContainer.appendChild(card);

        const footer = el("div", "text-muted small mt-3",
            "Source reference: NIST Cybersecurity Framework 2.0 (2024).");
        gapsContainer.appendChild(footer);
    }

    await loadAll();
}
