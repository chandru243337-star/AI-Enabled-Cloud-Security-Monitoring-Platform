/**
 * pages/threat.js - Unified Findings, Rule-Based Threat Detection & VPC Network Analysis
 */
import { apiFetch, dom, getCurrentUser } from "../core.js";

// ============================================================================
// Unified Findings Viewer
// ============================================================================

const SEVERITY_BADGE = {
    CRITICAL: "badge bg-danger",
    HIGH:     "badge bg-warning text-dark",
    MEDIUM:   "badge bg-info text-dark",
    LOW:      "badge bg-secondary",
    INFO:     "badge bg-light text-dark border"
};

const CATEGORIES = ["", "CSPM", "AUTHENTICATION", "AUTHORIZATION", "IAM_CHANGE",
                    "CONFIG_CHANGE", "DATA_ACCESS", "NETWORK_FLOW", "RESOURCE_MGMT", "OTHER"];
const SEVERITIES  = ["", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

export async function renderFindings(container) {
    container.innerHTML = "";
    getCurrentUser();

    const hdr = dom("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(dom("h2", "h4 mb-0", "Security Findings"));
    hdr.appendChild(dom("span", "badge bg-info text-dark", "SAMPLE DATA"));
    container.appendChild(hdr);

    const filterCard = dom("div", "card shadow-sm mb-3");
    const filterBody = dom("div", "card-body py-2");
    filterCard.appendChild(filterBody);
    container.appendChild(filterCard);

    const filterRow = dom("div", "row g-2");

    function addSelect(label, options, id) {
        const col = dom("div", "col-md-2");
        const sel = dom("select", "form-select form-select-sm");
        sel.id = id;
        options.forEach(o => {
            const opt = dom("option", "", o || "— " + label + " —");
            opt.value = o;
            sel.appendChild(opt);
        });
        col.appendChild(sel);
        filterRow.appendChild(col);
        return sel;
    }

    function addInput(placeholder, id, type = "text") {
        const col = dom("div", "col-md-2");
        const inp = dom("input", "form-control form-control-sm");
        inp.id = id; inp.type = type; inp.placeholder = placeholder;
        col.appendChild(inp);
        filterRow.appendChild(col);
        return inp;
    }

    const selCategory  = addSelect("Category", CATEGORIES, "fi-cat");
    const selSeverity  = addSelect("Severity", SEVERITIES, "fi-sev");
    const inpRuleId    = addInput("Rule ID (e.g. CSPM-001)", "fi-rule");
    const inpEntity    = addInput("Entity key contains…", "fi-entity");
    const inpQ         = addInput("Title search…", "fi-q");
    const selActive    = addSelect("Active?", ["", "true", "false"], "fi-active");

    const colBtn = dom("div", "col-md-auto");
    const btnFilter = dom("button", "btn btn-sm btn-primary", "Filter");
    const btnReset  = dom("button", "btn btn-sm btn-outline-secondary ms-2", "Reset");
    colBtn.appendChild(btnFilter); colBtn.appendChild(btnReset);
    filterRow.appendChild(colBtn);
    filterBody.appendChild(filterRow);

    const resultsArea = dom("div", "");
    container.appendChild(resultsArea);

    const modalDiv = dom("div", "modal fade");
    modalDiv.id = "finding-modal";
    modalDiv.setAttribute("tabindex", "-1");
    modalDiv.innerHTML = `
      <div class="modal-dialog modal-lg modal-dialog-scrollable">
        <div class="modal-content">
          <div class="modal-header">
            <h5 class="modal-title" id="finding-modal-title">Finding Detail</h5>
            <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
          </div>
          <div class="modal-body" id="finding-modal-body"></div>
        </div>
      </div>`;
    container.appendChild(modalDiv);

    let currentPage = 0;
    const pageSize = 50;

    async function load(page = 0) {
        currentPage = page;
        const params = new URLSearchParams();
        const cat   = selCategory.value;  if (cat)    params.set("category", cat);
        const sev   = selSeverity.value;  if (sev)    params.set("severity", sev);
        const rule  = inpRuleId.value.trim(); if (rule) params.set("ruleId", rule);
        const ent   = inpEntity.value.trim();  if (ent)  params.set("entity", ent);
        const q     = inpQ.value.trim();       if (q)    params.set("q", q);
        const act   = selActive.value;    if (act)    params.set("active", act);
        params.set("page", String(page));
        params.set("size", String(pageSize));
        params.set("sort", "-firstSeen");

        resultsArea.innerHTML = `<div class="text-center py-4 text-muted">Loading findings…</div>`;
        try {
            const data = await apiFetch("/api/findings?" + params.toString());
            renderTable(data);
        } catch (err) {
            resultsArea.innerHTML = "";
            resultsArea.appendChild(dom("div", "alert alert-danger", "Failed to load findings: " + err.message));
        }
    }

    function renderTable(data) {
        resultsArea.innerHTML = "";
        const { content, totalElements, totalPages, page } = data;
        const info = dom("div", "d-flex justify-content-between align-items-center mb-2");
        info.appendChild(dom("span", "text-muted small",
            `Showing ${content.length} of ${totalElements} findings`));
        resultsArea.appendChild(info);

        if (content.length === 0) {
            resultsArea.appendChild(dom("div", "alert alert-info", "No findings match the current filters."));
            return;
        }

        const wrap = dom("div", "table-responsive");
        const table = dom("table", "table table-sm table-hover align-middle");
        const thead = dom("thead", "table-light");
        const hr = dom("tr");
        ["ID", "Rule", "Category", "Severity", "Title", "Resource", "Active", "First Seen", ""].forEach(h =>
            hr.appendChild(dom("th", "text-nowrap", h)));
        thead.appendChild(hr);
        table.appendChild(thead);

        const tbody = dom("tbody");
        content.forEach(f => {
            const tr = dom("tr");
            tr.appendChild(dom("td", "text-muted small", String(f.id)));
            tr.appendChild(dom("td", "fw-semibold text-nowrap", f.ruleId));
            tr.appendChild(dom("td", "small", f.category));
            const sevTd = dom("td");
            sevTd.appendChild(dom("span", SEVERITY_BADGE[f.severity] || "badge bg-secondary", f.severity));
            tr.appendChild(sevTd);
            tr.appendChild(dom("td", "small", f.title));
            tr.appendChild(dom("td", "small text-muted", f.resourceName || f.entityKey || "—"));
            const actTd = dom("td");
            actTd.appendChild(dom("span", f.active ? "badge bg-success" : "badge bg-secondary",
                f.active ? "Active" : "Resolved"));
            tr.appendChild(actTd);
            tr.appendChild(dom("td", "small text-nowrap text-muted",
                f.firstSeen ? new Date(f.firstSeen).toLocaleDateString() : "—"));
            const detailTd = dom("td");
            const btn = dom("button", "btn btn-sm btn-outline-secondary", "Inspect");
            btn.addEventListener("click", () => openDetail(f.id));
            detailTd.appendChild(btn);
            tr.appendChild(detailTd);
            tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        wrap.appendChild(table);
        resultsArea.appendChild(wrap);

        if (totalPages > 1) {
            const pg = dom("nav", "");
            const ul = dom("ul", "pagination pagination-sm");
            for (let i = 0; i < totalPages; i++) {
                const li = dom("li", "page-item" + (i === page ? " active" : ""));
                const a = dom("a", "page-link", String(i + 1));
                a.href = "#";
                const pageNum = i;
                a.addEventListener("click", e => { e.preventDefault(); load(pageNum); });
                li.appendChild(a); ul.appendChild(li);
            }
            pg.appendChild(ul);
            resultsArea.appendChild(pg);
        }
    }

    async function openDetail(id) {
        const body = document.getElementById("finding-modal-body");
        const title = document.getElementById("finding-modal-title");
        body.innerHTML = "<div class='text-muted'>Loading…</div>";
        const bsModal = new bootstrap.Modal(document.getElementById("finding-modal"));
        bsModal.show();
        try {
            const f = await apiFetch("/api/findings/" + id);
            title.textContent = f.title;
            body.innerHTML = "";

            const dl = dom("dl", "row mb-0");
            function dd(label, value) {
                dl.appendChild(dom("dt", "col-sm-3", label));
                const d = dom("dd", "col-sm-9");
                d.textContent = value ?? "—";
                dl.appendChild(d);
            }
            dd("Rule ID", f.ruleId);
            dd("Category", f.category);
            dd("Severity", f.severity);
            dd("Active", f.active ? "Yes" : "No (Resolved)");
            dd("Resource", f.resourceName || "—");
            dd("Entity", f.entityKey || "—");
            dd("First Seen", f.firstSeen ? new Date(f.firstSeen).toLocaleString() : "—");
            dd("Last Seen", f.lastSeen ? new Date(f.lastSeen).toLocaleString() : "—");
            dd("Observed", f.observedValue || "—");
            dd("Threshold", f.thresholdValue || "—");
            dd("Explanation", f.explanation || "—");
            dd("Recommended Action", f.recommendedAction || "—");
            body.appendChild(dl);

            if (f.evidenceJson) {
                body.appendChild(dom("h6", "mt-3 mb-1", "Evidence JSON"));
                const pre = dom("pre", "bg-light p-2 rounded small");
                pre.style.maxHeight = "250px";
                pre.style.overflow = "auto";
                pre.textContent = (() => {
                    try { return JSON.stringify(JSON.parse(f.evidenceJson), null, 2); }
                    catch { return f.evidenceJson; }
                })();
                body.appendChild(pre);
            }
            const badge = dom("div", "mt-2");
            badge.appendChild(dom("span", "badge bg-warning text-dark", "SAMPLE DATA"));
            body.appendChild(badge);
        } catch (err) {
            body.innerHTML = "";
            body.appendChild(dom("div", "alert alert-danger", "Failed to load finding: " + err.message));
        }
    }

    btnFilter.addEventListener("click", () => load(0));
    btnReset.addEventListener("click", () => {
        [selCategory, selSeverity, selActive].forEach(s => s.value = "");
        [inpRuleId, inpEntity, inpQ].forEach(i => i.value = "");
        load(0);
    });
    [inpRuleId, inpEntity, inpQ].forEach(i =>
        i.addEventListener("keydown", e => { if (e.key === "Enter") load(0); }));

    await load(0);
}

// ============================================================================
// Rule-Based Anomaly & Intrusion Detection
// ============================================================================

export async function renderDetection(container) {
    container.innerHTML = "";
    const user = getCurrentUser();
    const isAdmin = user && user.role === "ADMIN";

    const hdr = dom("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(dom("h2", "h4 mb-0", "Rule-Based Threat Detection"));
    if (isAdmin) {
        const btnRun = dom("button", "btn btn-primary btn-sm", "Run Detection (All Logs)");
        btnRun.addEventListener("click", async () => {
            btnRun.disabled = true;
            try {
                await apiFetch("/api/detections/run", {
                    method: "POST",
                    body: JSON.stringify({ scope: "ALL" })
                });
                await load();
            } catch (e) {
                alert("Detection run failed: " + e.message);
            } finally {
                btnRun.disabled = false;
            }
        });
        hdr.appendChild(btnRun);
    }
    container.appendChild(hdr);

    const rulesBox = dom("div", "mb-4");
    const runsBox = dom("div", "mb-4");
    container.appendChild(rulesBox);
    container.appendChild(runsBox);

    async function load() {
        try {
            const [rules, runs] = await Promise.all([
                apiFetch("/api/detections/rules"),
                apiFetch("/api/detections/runs")
            ]);
            renderRules(rules);
            renderRuns(runs);
        } catch (e) {
            rulesBox.innerHTML = "";
            rulesBox.appendChild(dom("div", "alert alert-danger", "Failed to load detection data: " + e.message));
        }
    }

    function renderRules(rules) {
        rulesBox.innerHTML = "";
        const card = dom("div", "card shadow-sm");
        card.appendChild(dom("div", "card-header fw-semibold bg-white", `Detection Rules (${rules.length})`));
        const tbl = dom("table", "table table-sm table-hover mb-0 align-middle");
        const thead = dom("thead", "table-light");
        const hr = dom("tr");
        ["Rule ID", "Name", "Category", "Severity", "Enabled", "Description"].forEach(h => hr.appendChild(dom("th", "", h)));
        thead.appendChild(hr);
        tbl.appendChild(thead);

        const tbody = dom("tbody");
        rules.forEach(r => {
            const tr = dom("tr");
            tr.appendChild(dom("td", "fw-semibold", r.ruleId));
            tr.appendChild(dom("td", "", r.name));
            tr.appendChild(dom("td", "small", r.category));
            tr.appendChild(dom("td", "", r.severity));
            tr.appendChild(dom("td", "", r.enabled ? "Yes" : "No"));
            tr.appendChild(dom("td", "small text-muted", r.description));
            tbody.appendChild(tr);
        });
        tbl.appendChild(tbody);
        card.appendChild(tbl);
        rulesBox.appendChild(card);
    }

    function renderRuns(runs) {
        runsBox.innerHTML = "";
        const card = dom("div", "card shadow-sm");
        card.appendChild(dom("div", "card-header fw-semibold bg-white", `Recent Detection Runs (${runs.length})`));
        const ul = dom("ul", "list-group list-group-flush");
        if (runs.length === 0) {
            ul.appendChild(dom("li", "list-group-item text-muted", "No detection runs yet."));
        } else {
            runs.slice(0, 10).forEach(run => {
                const li = dom("li", "list-group-item d-flex justify-content-between small");
                li.appendChild(dom("span", "", `Run #${run.id} (${run.scope}) — ${run.logsScanned} logs, +${run.findingsCreated} findings`));
                li.appendChild(dom("span", "badge bg-success", run.status));
                ul.appendChild(li);
            });
        }
        card.appendChild(ul);
        runsBox.appendChild(card);
    }

    await load();
}

// ============================================================================
// VPC Network Traffic Analysis
// ============================================================================

export async function renderNetwork(container) {
    container.innerHTML = "";
    const hdr = dom("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(dom("h2", "h4 mb-0", "VPC Network Traffic Analysis"));
    hdr.appendChild(dom("span", "badge bg-info text-dark", "SAMPLE FLOWS (No Packet Inspection)"));
    container.appendChild(hdr);

    const filterRow = dom("div", "row g-2 mb-3");
    const inpSrc = dom("input", "form-control form-control-sm");
    inpSrc.placeholder = "Source IP";
    const inpDst = dom("input", "form-control form-control-sm");
    inpDst.placeholder = "Dest IP";
    const selOutcome = dom("select", "form-select form-select-sm");
    ["", "ALLOWED", "DENIED"].forEach(o => {
        const opt = dom("option", "", o || "All Outcomes");
        opt.value = o;
        selOutcome.appendChild(opt);
    });
    const btnGo = dom("button", "btn btn-sm btn-primary", "Apply");

    [inpSrc, inpDst, selOutcome].forEach(c => {
        const col = dom("div", "col-md-2");
        col.appendChild(c);
        filterRow.appendChild(col);
    });
    const colB = dom("div", "col-md-auto");
    colB.appendChild(btnGo);
    filterRow.appendChild(colB);
    container.appendChild(filterRow);

    const content = dom("div", "");
    container.appendChild(content);

    async function load() {
        const p = new URLSearchParams();
        if (inpSrc.value.trim()) p.set("sourceIp", inpSrc.value.trim());
        if (inpDst.value.trim()) p.set("destIp", inpDst.value.trim());
        if (selOutcome.value) p.set("outcome", selOutcome.value);

        content.innerHTML = "<div class='text-muted'>Loading network summary...</div>";
        try {
            const s = await apiFetch("/api/network/summary?" + p.toString());
            renderSummary(s);
        } catch (err) {
            content.innerHTML = "";
            content.appendChild(dom("div", "alert alert-danger", "Failed to load network summary: " + err.message));
        }
    }

    function renderSummary(s) {
        content.innerHTML = "";
        const kpis = dom("div", "row g-3 mb-4");
        [
            ["Total Flows", s.totalFlows],
            ["Total Bytes", s.totalBytes !== null ? s.totalBytes.toLocaleString() : "N/A"],
            ["Allowed", s.allowedCount],
            ["Denied", s.deniedCount]
        ].forEach(([label, val]) => {
            const col = dom("div", "col-md-3");
            const card = dom("div", "card shadow-sm p-3 text-center");
            card.appendChild(dom("div", "text-muted small", label));
            card.appendChild(dom("div", "fs-4 fw-bold", String(val)));
            col.appendChild(card);
            kpis.appendChild(col);
        });
        content.appendChild(kpis);

        if (s.topTalkers) {
            const card = dom("div", "card shadow-sm mb-3");
            card.appendChild(dom("div", "card-header fw-semibold bg-white", "Top Talkers (by bytes)"));
            const ul = dom("ul", "list-group list-group-flush");
            s.topTalkers.forEach(t => {
                const li = dom("li", "list-group-item d-flex justify-content-between");
                li.appendChild(dom("span", "fw-semibold", t.sourceIp));
                li.appendChild(dom("span", "text-muted small", `${t.bytes.toLocaleString()} bytes (${t.flows} flows)`));
                ul.appendChild(li);
            });
            card.appendChild(ul);
            content.appendChild(card);
        }

        if (s.unusualPatterns && s.unusualPatterns.length > 0) {
            const card = dom("div", "card shadow-sm");
            card.appendChild(dom("div", "card-header fw-semibold bg-white", "Unusual Network Patterns (Findings)"));
            const ul = dom("ul", "list-group list-group-flush");
            s.unusualPatterns.forEach(f => {
                const li = dom("li", "list-group-item d-flex justify-content-between");
                li.appendChild(dom("span", "", `${f.ruleId}: ${f.title}`));
                li.appendChild(dom("span", "badge bg-warning text-dark", f.severity));
                ul.appendChild(li);
            });
            card.appendChild(ul);
            content.appendChild(card);
        }
    }

    btnGo.addEventListener("click", load);
    await load();
}
