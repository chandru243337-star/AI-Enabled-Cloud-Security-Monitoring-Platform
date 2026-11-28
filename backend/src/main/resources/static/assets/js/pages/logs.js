/**
 * logs.js - Normalized Cloud Logs Viewer & Upload Page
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

const CATEGORIES = [
    "AUTHENTICATION", "AUTHORIZATION", "IAM_CHANGE",
    "CONFIG_CHANGE", "DATA_ACCESS", "NETWORK_FLOW",
    "RESOURCE_MGMT", "OTHER"
];
const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const OUTCOMES = ["SUCCESS", "FAILURE", "ALLOWED", "DENIED", "UNKNOWN"];

export function renderLogs(container) {
    const user = getCurrentUser();
    const isAdmin = user && user.role === "ADMIN";

    const state = {
        page: 0,
        size: 20,
        filters: {
            q: "",
            sourceType: "",
            category: "",
            severity: "",
            outcome: "",
            sourceIp: "",
            actor: ""
        }
    };

    const uploadResultBox = el("div", { class: "mt-3 d-none" });
    const tableRegion = el("div", { class: "mt-3" });
    const paginationRegion = el("div", { class: "mt-3 d-flex justify-content-between align-items-center" });

    const header = el("div", { class: "d-flex justify-content-between align-items-center mb-3" },
        el("div", {},
            el("h3", { class: "mb-1" }, "📜 Normalized Cloud Logs"),
            el("p", { class: "text-muted small mb-0" }, "Explore normalized CloudTrail JSON and VPC Flow CSV events.")
        ),
        createProvenanceBadge("SAMPLE")
    );

    const children = [header];

    // Admin-only Upload Card
    if (isAdmin) {
        const fileInput = el("input", {
            type: "file",
            class: "form-control form-control-sm",
            accept: ".json,.jsonl,.csv"
        });
        const sourceSelect = el("select", { class: "form-select form-select-sm" },
            el("option", { value: "CLOUDTRAIL" }, "CLOUDTRAIL (.json / .jsonl)"),
            el("option", { value: "VPC_FLOW" }, "VPC_FLOW (.csv)")
        );
        const uploadBtn = el("button", { type: "submit", class: "btn btn-sm btn-primary" }, "Upload & Normalize");

        const uploadForm = el("form", {
            class: "row g-2 align-items-end",
            onsubmit: async (e) => {
                e.preventDefault();
                if (!fileInput.files || fileInput.files.length === 0) {
                    showToast("Validation", "Please select a log file to upload.", "error");
                    return;
                }
                const formData = new FormData();
                formData.append("file", fileInput.files[0]);
                formData.append("sourceType", sourceSelect.value);

                uploadBtn.disabled = true;
                uploadBtn.textContent = "Uploading...";
                uploadResultBox.classList.add("d-none");

                try {
                    const res = await apiRequest("/api/logs/upload", {
                        method: "POST",
                        body: formData
                    });
                    renderUploadResult(uploadResultBox, res);
                    showToast("Upload Complete", `Accepted ${res.accepted} records (${res.duplicates} duplicates, ${res.rejected} rejected).`, "success");
                    fileInput.value = "";
                    state.page = 0;
                    await loadLogs();
                } catch (err) {
                    renderUploadError(uploadResultBox, err.message);
                } finally {
                    uploadBtn.disabled = false;
                    uploadBtn.textContent = "Upload & Normalize";
                }
            }
        },
            el("div", { class: "col-md-5" },
                el("label", { class: "form-label small text-muted mb-1" }, "Log File (.json, .jsonl, .csv)"),
                fileInput
            ),
            el("div", { class: "col-md-4" },
                el("label", { class: "form-label small text-muted mb-1" }, "Source Type"),
                sourceSelect
            ),
            el("div", { class: "col-md-3 d-grid" }, uploadBtn)
        );

        const uploadCard = el("div", { class: "card mb-3" },
            el("div", { class: "card-body" },
                el("h6", { class: "card-title mb-2" }, "Upload Sample Logs (ADMIN)"),
                uploadForm,
                uploadResultBox
            )
        );
        children.push(uploadCard);
    }

    // Filter Bar
    const qInput = el("input", { type: "text", class: "form-control form-control-sm", placeholder: "Search event, actor, IP, resource..." });
    const sourceFilter = buildSelect("All Sources", ["CLOUDTRAIL", "VPC_FLOW"]);
    const catFilter = buildSelect("All Categories", CATEGORIES);
    const sevFilter = buildSelect("All Severities", SEVERITIES);
    const outFilter = buildSelect("All Outcomes", OUTCOMES);
    const ipInput = el("input", { type: "text", class: "form-control form-control-sm", placeholder: "Source IP" });
    const actorInput = el("input", { type: "text", class: "form-control form-control-sm", placeholder: "Actor" });

    const applyFilters = async (e) => {
        if (e) e.preventDefault();
        state.filters = {
            q: qInput.value.trim(),
            sourceType: sourceFilter.value,
            category: catFilter.value,
            severity: sevFilter.value,
            outcome: outFilter.value,
            sourceIp: ipInput.value.trim(),
            actor: actorInput.value.trim()
        };
        state.page = 0;
        await loadLogs();
    };

    const clearFilters = async () => {
        qInput.value = "";
        sourceFilter.value = "";
        catFilter.value = "";
        sevFilter.value = "";
        outFilter.value = "";
        ipInput.value = "";
        actorInput.value = "";
        await applyFilters();
    };

    const filterCard = el("div", { class: "card mb-3" },
        el("div", { class: "card-body" },
            el("form", { class: "row g-2", onsubmit: applyFilters },
                el("div", { class: "col-md-3" }, qInput),
                el("div", { class: "col-md-2" }, sourceFilter),
                el("div", { class: "col-md-2" }, catFilter),
                el("div", { class: "col-md-2" }, sevFilter),
                el("div", { class: "col-md-3" }, outFilter),
                el("div", { class: "col-md-3" }, ipInput),
                el("div", { class: "col-md-3" }, actorInput),
                el("div", { class: "col-md-6 d-flex gap-2 justify-content-end" },
                    el("button", { type: "submit", class: "btn btn-sm btn-primary" }, "Apply Filters"),
                    el("button", { type: "button", class: "btn btn-sm btn-outline-secondary", onclick: clearFilters }, "Clear")
                )
            )
        )
    );

    children.push(filterCard, tableRegion, paginationRegion);
    container.replaceChildren(...children);

    async function loadLogs() {
        showLoading(tableRegion, "Loading normalized logs...");
        paginationRegion.replaceChildren();

        const params = new URLSearchParams();
        params.set("page", String(state.page));
        params.set("size", String(state.size));
        Object.entries(state.filters).forEach(([k, v]) => {
            if (v) params.set(k, v);
        });

        try {
            const pageData = await apiRequest(`/api/logs?${params.toString()}`);
            if (!pageData.content || pageData.content.length === 0) {
                showEmpty(tableRegion, "No logs match the selected filters. Upload sample logs to get started.");
                return;
            }
            renderTable(pageData.content);
            renderPagination(pageData);
        } catch (err) {
            showError(tableRegion, err.message || "Failed to load logs.");
        }
    }

    function renderTable(rows) {
        const tbody = el("tbody", {},
            rows.map(row => {
                const ipDisplay = row.destIp ? `${row.sourceIp || "-"} -> ${row.destIp}:${row.destPort || ""}` : (row.sourceIp || "-");
                const detailBtn = el("button", {
                    type: "button",
                    class: "btn btn-xs btn-outline-info btn-sm py-0 px-2",
                    onclick: () => openLogDetail(row.id)
                }, "Inspect");

                return el("tr", {},
                    el("td", { class: "small text-nowrap" }, formatUtc(row.eventTime)),
                    el("td", {}, createBadge(row.sourceType, "bg-secondary")),
                    el("td", { class: "small" }, row.eventCategory),
                    el("td", { class: "small fw-semibold" }, row.eventName || "-"),
                    el("td", { class: "small" }, row.actor || "-"),
                    el("td", { class: "small font-monospace" }, ipDisplay),
                    el("td", {}, createBadge(row.outcome, outcomeBadgeClass(row.outcome))),
                    el("td", {}, createSeverityBadge(row.severity)),
                    el("td", {}, createProvenanceBadge(row.provenance)),
                    el("td", {}, detailBtn)
                );
            })
        );

        const table = el("div", { class: "table-responsive card" },
            el("table", { class: "table table-dark table-hover table-sm align-middle mb-0" },
                el("thead", {},
                    el("tr", {},
                        el("th", {}, "Event Time (UTC)"),
                        el("th", {}, "Source"),
                        el("th", {}, "Category"),
                        el("th", {}, "Event Name"),
                        el("th", {}, "Actor"),
                        el("th", {}, "IP / Flow"),
                        el("th", {}, "Outcome"),
                        el("th", {}, "Severity"),
                        el("th", {}, "Provenance"),
                        el("th", {}, "Detail")
                    )
                ),
                tbody
            )
        );
        tableRegion.replaceChildren(table);
    }

    function renderPagination(pageData) {
        const info = el("span", { class: "small text-muted" },
            `Showing page ${pageData.page + 1} of ${Math.max(1, pageData.totalPages)} (${pageData.totalElements} total logs)`
        );

        const prevBtn = el("button", {
            class: "btn btn-sm btn-outline-secondary",
            disabled: pageData.page <= 0 ? "disabled" : null,
            onclick: async () => {
                if (state.page > 0) {
                    state.page--;
                    await loadLogs();
                }
            }
        }, "Previous");

        const nextBtn = el("button", {
            class: "btn btn-sm btn-outline-secondary",
            disabled: pageData.page + 1 >= pageData.totalPages ? "disabled" : null,
            onclick: async () => {
                if (pageData.page + 1 < pageData.totalPages) {
                    state.page++;
                    await loadLogs();
                }
            }
        }, "Next");

        paginationRegion.replaceChildren(info, el("div", { class: "d-flex gap-2" }, prevBtn, nextBtn));
    }

    async function openLogDetail(logId) {
        try {
            const detail = await apiRequest(`/api/logs/${logId}`);
            showDetailModal(detail);
        } catch (err) {
            showToast("Detail Error", err.message || "Unable to fetch log detail", "error");
        }
    }

    loadLogs();
}

function showDetailModal(detail) {
    const modalContainer = document.getElementById("modal-container");
    if (!modalContainer) return;

    let prettyJson = detail.rawJson || "";
    try {
        prettyJson = JSON.stringify(JSON.parse(prettyJson), null, 2);
    } catch (ignored) {}

    const pre = el("pre", {
        class: "bg-dark text-light p-3 rounded border border-secondary small",
        style: "max-height: 320px; overflow: auto;"
    });
    pre.textContent = prettyJson;

    const closeModal = () => modalContainer.replaceChildren();

    const modalEl = el("div", { class: "modal d-block", style: "background: rgba(0,0,0,0.65);", tabindex: "-1" },
        el("div", { class: "modal-dialog modal-lg modal-dialog-scrollable" },
            el("div", { class: "modal-content bg-body-tertiary border-secondary" },
                el("div", { class: "modal-header border-secondary" },
                    el("h5", { class: "modal-title" }, `Log #${detail.id} — ${detail.eventName || detail.sourceType}`),
                    el("button", { type: "button", class: "btn-close", onclick: closeModal })
                ),
                el("div", { class: "modal-body" },
                    el("div", { class: "row g-2 small mb-3" },
                        kv("Source Type", detail.sourceType),
                        kv("Category", detail.eventCategory),
                        kv("Outcome", detail.outcome),
                        kv("Severity", detail.severity),
                        kv("Actor", detail.actor || "-"),
                        kv("Source IP", detail.sourceIp || "-"),
                        kv("Dest IP", detail.destIp ? `${detail.destIp}:${detail.destPort || ""}` : "-"),
                        kv("Resource", detail.resource || "-"),
                        kv("Error Code", detail.errorCode || "-"),
                        kv("Event Time", formatUtc(detail.eventTime)),
                        kv("Provenance", detail.provenance)
                    ),
                    el("h6", { class: "small text-muted mb-1" }, "Raw Payload (rendered safely as text)"),
                    pre
                ),
                el("div", { class: "modal-footer border-secondary" },
                    el("button", { type: "button", class: "btn btn-sm btn-secondary", onclick: closeModal }, "Close")
                )
            )
        )
    );

    modalContainer.replaceChildren(modalEl);
}

function kv(label, value) {
    return el("div", { class: "col-md-6" },
        el("strong", { class: "text-muted" }, `${label}: `),
        el("span", {}, String(value ?? "-"))
    );
}

function buildSelect(placeholder, options) {
    return el("select", { class: "form-select form-select-sm" },
        el("option", { value: "" }, placeholder),
        ...options.map(o => el("option", { value: o }, o))
    );
}

function renderUploadResult(box, res) {
    box.className = "mt-3 alert alert-success small mb-0";
    const items = [
        el("div", { class: "fw-semibold" },
            `Upload #${res.uploadId} (${res.provenance}): Accepted=${res.accepted}, Rejected=${res.rejected}, Duplicates=${res.duplicates}`
        )
    ];
    if (res.errors && res.errors.length > 0) {
        items.push(
            el("ul", { class: "mb-0 mt-1" },
                res.errors.map(err => el("li", {}, err))
            )
        );
    }
    box.replaceChildren(...items);
}

function renderUploadError(box, msg) {
    box.className = "mt-3 alert alert-danger small mb-0";
    box.replaceChildren(el("div", {}, msg || "Upload failed."));
}

function outcomeBadgeClass(outcome) {
    switch (outcome) {
        case "SUCCESS":
        case "ALLOWED":
            return "bg-success";
        case "FAILURE":
        case "DENIED":
            return "bg-danger";
        default:
            return "bg-secondary";
    }
}

function formatUtc(isoStr) {
    if (!isoStr) return "-";
    return String(isoStr).replace("T", " ").replace("Z", " UTC");
}
