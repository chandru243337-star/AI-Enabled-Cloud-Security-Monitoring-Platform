/**
 * pages/posture.js - Cloud Security Posture Management (CSPM) & NIST CSF 2.0 Compliance
 */
import {
    apiRequest,
    apiFetch,
    getCurrentUser,
    el,
    dom,
    createBadge,
    createSeverityBadge,
    createProvenanceBadge,
    showToast,
    showLoading,
    showEmpty,
    showError
} from "../core.js";

// ============================================================================
// CSPM Findings & Configuration Snapshot Scanner
// ============================================================================

export function renderCspm(container) {
    const user = getCurrentUser();
    const isAdmin = user && user.role === "ADMIN";

    let activeFilter = "true";
    let severityFilter = "";

    const banner = el("div", { class: "alert alert-info py-2 px-3 small mb-3" },
        el("strong", {}, "Educational CSPM Prototype: "),
        "Evaluates 8 posture checks against uploaded SAMPLE configuration snapshots only. Does not connect to or scan real cloud accounts."
    );

    const header = el("div", { class: "d-flex justify-content-between align-items-center mb-3" },
        el("div", {},
            el("h3", { class: "mb-1" }, "☁️ Cloud Security Posture Management (CSPM)"),
            el("p", { class: "text-muted small mb-0" }, "Configuration checks (CSPM-001 through CSPM-008) over sample cloud resource snapshots.")
        ),
        createProvenanceBadge("SAMPLE")
    );

    const children = [banner, header];

    if (isAdmin) {
        const fileInput = el("input", { type: "file", class: "form-control form-control-sm", accept: ".json" });
        const uploadBtn = el("button", { type: "submit", class: "btn btn-sm btn-primary" }, "Upload Config Snapshot");
        const scanBtn = el("button", {
            type: "button",
            class: "btn btn-sm btn-warning",
            onclick: async () => {
                scanBtn.disabled = true;
                scanBtn.textContent = "Scanning...";
                try {
                    const summary = await apiRequest("/api/cspm/scan", { method: "POST" });
                    showToast("CSPM Scan Complete",
                        `Scanned ${summary.resourcesScanned} resources: ${summary.activeFindings} active findings (${summary.created} new, ${summary.resolved} resolved).`,
                        "success");
                    await loadFindings();
                } catch (err) {
                    showToast("Scan Failed", err.message, "error");
                } finally {
                    scanBtn.disabled = false;
                    scanBtn.textContent = "Run CSPM Scan";
                }
            }
        }, "Run CSPM Scan");

        const form = el("form", {
            class: "row g-2 align-items-end",
            onsubmit: async (e) => {
                e.preventDefault();
                if (!fileInput.files || fileInput.files.length === 0) {
                    showToast("Validation", "Select config_resources.json first.", "error");
                    return;
                }
                const fd = new FormData();
                fd.append("file", fileInput.files[0]);
                uploadBtn.disabled = true;
                try {
                    const res = await apiRequest("/api/cspm/resources/upload", { method: "POST", body: fd });
                    showToast("Resources Uploaded", `Upserted ${res.resourcesUpserted} SAMPLE resources.`, "success");
                    fileInput.value = "";
                } finally {
                    uploadBtn.disabled = false;
                }
            }
        },
            el("div", { class: "col-md-5" },
                el("label", { class: "form-label small text-muted mb-1" }, "Config Snapshot (.json)"),
                fileInput
            ),
            el("div", { class: "col-md-3 d-grid" }, uploadBtn),
            el("div", { class: "col-md-4 d-grid" }, scanBtn)
        );

        children.push(el("div", { class: "card mb-3" },
            el("div", { class: "card-body" },
                el("h6", { class: "card-title mb-2" }, "Snapshot & Scan Controls (ADMIN)"),
                form
            )
        ));
    }

    const sevSelect = el("select", {
        class: "form-select form-select-sm",
        onchange: () => { severityFilter = sevSelect.value; loadFindings(); }
    },
        el("option", { value: "" }, "All Severities"),
        ...["CRITICAL", "HIGH", "MEDIUM", "LOW"].map(s => el("option", { value: s }, s))
    );

    const statusSelect = el("select", {
        class: "form-select form-select-sm",
        onchange: () => { activeFilter = statusSelect.value; loadFindings(); }
    },
        el("option", { value: "true" }, "Active Findings Only"),
        el("option", { value: "" }, "All Findings (incl. Resolved)")
    );

    const filterRow = el("div", { class: "row g-2 mb-3" },
        el("div", { class: "col-md-3" }, sevSelect),
        el("div", { class: "col-md-3" }, statusSelect)
    );

    const tableRegion = el("div", {});
    children.push(filterRow, tableRegion);
    container.replaceChildren(...children);

    async function loadFindings() {
        showLoading(tableRegion, "Loading CSPM findings...");
        try {
            const url = activeFilter === "true" ? "/api/cspm/findings?active=true" : "/api/cspm/findings";
            let rows = await apiRequest(url);
            if (severityFilter) {
                rows = rows.filter(r => r.severity === severityFilter);
            }
            if (!rows || rows.length === 0) {
                showEmpty(tableRegion, "No CSPM findings found. Upload config_resources.json and run a scan.");
                return;
            }
            renderTable(rows);
        } catch (err) {
            showError(tableRegion, err.message || "Failed to load CSPM findings.");
        }
    }

    function renderTable(rows) {
        const tbody = el("tbody", {},
            rows.map(f => el("tr", {},
                el("td", { class: "small fw-semibold font-monospace" }, f.ruleId),
                el("td", { class: "small" }, f.resourceType || "-"),
                el("td", { class: "small fw-semibold" }, f.resourceName || f.entityKey),
                el("td", { class: "small" }, f.title),
                el("td", {}, createSeverityBadge(f.severity)),
                el("td", {}, createBadge(f.active ? "ACTIVE" : "RESOLVED", f.active ? "bg-danger" : "bg-secondary")),
                el("td", {}, createProvenanceBadge(f.provenance)),
                el("td", {}, el("button", {
                    type: "button",
                    class: "btn btn-sm btn-outline-info py-0 px-2",
                    onclick: () => openCspmFindingModal(f)
                }, "Inspect"))
            ))
        );

        tableRegion.replaceChildren(
            el("div", { class: "table-responsive card" },
                el("table", { class: "table table-dark table-hover table-sm align-middle mb-0" },
                    el("thead", {},
                        el("tr", {},
                            el("th", {}, "Check ID"),
                            el("th", {}, "Resource Type"),
                            el("th", {}, "Resource"),
                            el("th", {}, "Finding"),
                            el("th", {}, "Severity"),
                            el("th", {}, "Status"),
                            el("th", {}, "Provenance"),
                            el("th", {}, "Detail")
                        )
                    ),
                    tbody
                )
            )
        );
    }

    loadFindings();
}

function openCspmFindingModal(f) {
    const modalContainer = document.getElementById("modal-container");
    if (!modalContainer) return;

    const pre = el("pre", { class: "bg-dark text-light p-3 rounded border border-secondary small" });
    pre.textContent = f.evidenceJson || "{}";

    const close = () => modalContainer.replaceChildren();
    modalContainer.replaceChildren(
        el("div", { class: "modal d-block", style: "background: rgba(0,0,0,0.65);", tabindex: "-1" },
            el("div", { class: "modal-dialog modal-lg" },
                el("div", { class: "modal-content bg-body-tertiary border-secondary" },
                    el("div", { class: "modal-header border-secondary" },
                        el("h5", { class: "modal-title" }, `${f.ruleId}: ${f.title}`),
                        el("button", { type: "button", class: "btn-close", onclick: close })
                    ),
                    el("div", { class: "modal-body" },
                        el("p", { class: "small" }, el("strong", {}, "Resource: "), `${f.resourceType} / ${f.resourceName}`),
                        el("p", { class: "small" }, el("strong", {}, "Explanation: "), f.explanation),
                        el("p", { class: "small text-info" }, el("strong", {}, "Recommended Action: "), f.recommendedAction),
                        el("h6", { class: "small text-muted" }, "Evidence"),
                        pre
                    ),
                    el("div", { class: "modal-footer border-secondary" },
                        el("button", { type: "button", class: "btn btn-sm btn-secondary", onclick: close }, "Close")
                    )
                )
            )
        )
    );
}

// ============================================================================
// NIST CSF 2.0 Educational Checklist
// ============================================================================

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

    const header = dom("div", "d-flex justify-content-between align-items-center mb-3");
    header.appendChild(dom("h2", "h4 mb-0", "NIST CSF 2.0 Compliance Checklist"));
    container.appendChild(header);

    const banner = dom("div", "alert alert-info py-2",
        "Educational checklist aligned with NIST Cybersecurity Framework 2.0 (2024) — not a formal certification or compliance audit.");
    container.appendChild(banner);

    const summaryContainer = dom("div", "mb-4");
    const controlsContainer = dom("div", "mb-4");
    const gapsContainer = dom("div", "mb-4");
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
            summaryContainer.appendChild(dom("div", "alert alert-danger", `Failed to load compliance data: ${err.message}`));
        }
    }

    function renderSummary(s) {
        summaryContainer.innerHTML = "";
        const card = dom("div", "card shadow-sm");
        const body = dom("div", "card-body");

        const top = dom("div", "d-flex justify-content-between align-items-center mb-2");
        top.appendChild(dom("h5", "card-title mb-0", `Overall Completion: ${s.completionPercent}%`));
        top.appendChild(dom("span", "text-muted small",
            `Implemented: ${s.implemented} | Partial: ${s.partial} | Not Implemented: ${s.notImplemented} | Not Assessed: ${s.notAssessed} (Total: ${s.totalControls})`));
        body.appendChild(top);

        const progWrap = dom("div", "progress mb-3");
        progWrap.style.height = "18px";
        const progBar = dom("div", "progress-bar bg-primary");
        progBar.style.width = `${s.completionPercent}%`;
        progBar.textContent = `${s.completionPercent}%`;
        progWrap.appendChild(progBar);
        body.appendChild(progWrap);

        const fnRow = dom("div", "row g-2");
        (s.byFunction || []).forEach(fn => {
            const col = dom("div", "col-md-4 col-lg-2");
            const box = dom("div", "border rounded p-2 text-center bg-light");
            box.appendChild(dom("div", "fw-bold small", `${fn.functionCode} - ${fn.functionName}`));
            box.appendChild(dom("div", "fs-5 fw-semibold text-primary", `${fn.completionPercent}%`));
            box.appendChild(dom("div", "text-muted small", `${fn.totalControls} controls`));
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
            const card = dom("div", "card mb-3 shadow-sm");
            const headerDiv = dom("div", "card-header fw-semibold bg-white",
                `${fnCode} — ${list[0].functionName} (${list.length})`);
            card.appendChild(headerDiv);

            const tblWrap = dom("div", "table-responsive");
            const table = dom("table", "table table-sm table-hover mb-0 align-middle");
            const thead = dom("thead", "table-light");
            const hr = dom("tr");
            ["Code", "Category", "Description", "Status", "Evidence / Notes", ...(isAdmin ? ["Action"] : [])]
                .forEach(h => hr.appendChild(dom("th", "", h)));
            thead.appendChild(hr);
            table.appendChild(thead);

            const tbody = dom("tbody");
            list.forEach(ctrl => {
                const tr = dom("tr");
                tr.appendChild(dom("td", "fw-semibold text-nowrap", ctrl.code));
                tr.appendChild(dom("td", "fw-semibold", ctrl.categoryName));
                tr.appendChild(dom("td", "small", ctrl.description));

                const statusTd = dom("td");
                if (isAdmin) {
                    const sel = dom("select", "form-select form-select-sm");
                    STATUS_OPTIONS.forEach(opt => {
                        const o = dom("option", "", opt);
                        o.value = opt;
                        if (opt === ctrl.status) o.selected = true;
                        sel.appendChild(o);
                    });
                    sel.dataset.ctrlId = ctrl.id;
                    statusTd.appendChild(sel);
                } else {
                    statusTd.appendChild(dom("span", statusBadgeClass(ctrl.status), ctrl.status));
                }
                tr.appendChild(statusTd);

                const evTd = dom("td", "small");
                if (isAdmin) {
                    const evInput = dom("input", "form-control form-control-sm mb-1");
                    evInput.type = "text";
                    evInput.placeholder = "Evidence (<=1000 chars)";
                    evInput.value = ctrl.evidence || "";
                    const notesInput = dom("input", "form-control form-control-sm");
                    notesInput.type = "text";
                    notesInput.placeholder = "Notes (<=1000 chars)";
                    notesInput.value = ctrl.notes || "";
                    evTd.appendChild(evInput);
                    evTd.appendChild(notesInput);

                    const actTd = dom("td");
                    const saveBtn = dom("button", "btn btn-sm btn-outline-primary", "Save");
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
        const card = dom("div", "card shadow-sm");
        card.appendChild(dom("div", "card-header fw-semibold bg-white", `Open Gaps (${gaps.length})`));
        const body = dom("div", "card-body p-0");
        if (gaps.length === 0) {
            body.appendChild(dom("div", "p-3 text-success", "All 22 controls are marked IMPLEMENTED."));
        } else {
            const ul = dom("ul", "list-group list-group-flush");
            gaps.forEach(g => {
                const li = dom("li", "list-group-item");
                const top = dom("div", "d-flex justify-content-between align-items-center");
                top.appendChild(dom("span", "fw-semibold", `${g.code} — ${g.categoryName}`));
                top.appendChild(dom("span", statusBadgeClass(g.status), g.status));
                li.appendChild(top);
                li.appendChild(dom("div", "small text-muted mt-1", `Recommended: ${g.recommendedAction}`));
                ul.appendChild(li);
            });
            body.appendChild(ul);
        }
        card.appendChild(body);
        gapsContainer.appendChild(card);

        const footer = dom("div", "text-muted small mt-3",
            "Source reference: NIST Cybersecurity Framework 2.0 (2024).");
        gapsContainer.appendChild(footer);
    }

    await loadAll();
}
