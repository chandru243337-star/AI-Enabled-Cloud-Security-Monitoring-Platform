/**
 * cspm.js - Educational CSPM Findings & Configuration Snapshot Scanner
 */
import { apiRequest } from "../api.js";
import { getCurrentUser } from "../auth.js";
import {
    el,
    createBadge,
    createSeverityBadge,
    createProvenanceBadge,
    showToast,
    showLoading,
    showEmpty,
    showError
} from "../ui.js";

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
                    onclick: () => openFindingModal(f)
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

function openFindingModal(f) {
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
