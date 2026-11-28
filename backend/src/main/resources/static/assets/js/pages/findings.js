/**
 * pages/findings.js — Unified Findings viewer (02.5)
 * Shows findings from all sources: CSPM, detection, etc.
 * Filters: category, severity, ruleId, entity, active, provenance, date range, title search.
 */
import { apiFetch } from "../api.js";
import { getCurrentUser } from "../auth.js";

function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
}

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
    const user = getCurrentUser();

    // ---- Header ----------------------------------------------------------
    const hdr = el("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(el("h2", "h4 mb-0", "Security Findings"));
    hdr.appendChild(el("span", "badge bg-info text-dark", "SAMPLE DATA"));
    container.appendChild(hdr);

    // ---- Filter bar ------------------------------------------------------
    const filterCard = el("div", "card shadow-sm mb-3");
    const filterBody = el("div", "card-body py-2");
    filterCard.appendChild(filterBody);
    container.appendChild(filterCard);

    const filterRow = el("div", "row g-2");

    function addSelect(label, options, id) {
        const col = el("div", "col-md-2");
        const sel = el("select", "form-select form-select-sm");
        sel.id = id;
        options.forEach(o => {
            const opt = el("option", "", o || "— " + label + " —");
            opt.value = o;
            sel.appendChild(opt);
        });
        col.appendChild(sel);
        filterRow.appendChild(col);
        return sel;
    }

    function addInput(placeholder, id, type = "text") {
        const col = el("div", "col-md-2");
        const inp = el("input", "form-control form-control-sm");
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

    const colBtn = el("div", "col-md-auto");
    const btnFilter = el("button", "btn btn-sm btn-primary", "Filter");
    const btnReset  = el("button", "btn btn-sm btn-outline-secondary ms-2", "Reset");
    colBtn.appendChild(btnFilter); colBtn.appendChild(btnReset);
    filterRow.appendChild(colBtn);
    filterBody.appendChild(filterRow);

    // ---- Results area ---------------------------------------------------
    const resultsArea = el("div", "");
    container.appendChild(resultsArea);

    // ---- Detail modal ---------------------------------------------------
    const modalDiv = el("div", "modal fade");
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
            resultsArea.appendChild(el("div", "alert alert-danger", "Failed to load findings: " + err.message));
        }
    }

    function renderTable(data) {
        resultsArea.innerHTML = "";
        const { content, totalElements, totalPages, page } = data;
        const info = el("div", "d-flex justify-content-between align-items-center mb-2");
        info.appendChild(el("span", "text-muted small",
            `Showing ${content.length} of ${totalElements} findings`));
        resultsArea.appendChild(info);

        if (content.length === 0) {
            resultsArea.appendChild(el("div", "alert alert-info", "No findings match the current filters."));
            return;
        }

        const wrap = el("div", "table-responsive");
        const table = el("table", "table table-sm table-hover align-middle");
        const thead = el("thead", "table-light");
        const hr = el("tr");
        ["ID", "Rule", "Category", "Severity", "Title", "Resource", "Active", "First Seen", ""].forEach(h =>
            hr.appendChild(el("th", "text-nowrap", h)));
        thead.appendChild(hr);
        table.appendChild(thead);

        const tbody = el("tbody");
        content.forEach(f => {
            const tr = el("tr");
            tr.appendChild(el("td", "text-muted small", String(f.id)));
            tr.appendChild(el("td", "fw-semibold text-nowrap", f.ruleId));
            tr.appendChild(el("td", "small", f.category));
            const sevTd = el("td");
            sevTd.appendChild(el("span", SEVERITY_BADGE[f.severity] || "badge bg-secondary", f.severity));
            tr.appendChild(sevTd);
            tr.appendChild(el("td", "small", f.title));
            tr.appendChild(el("td", "small text-muted", f.resourceName || f.entityKey || "—"));
            const actTd = el("td");
            actTd.appendChild(el("span", f.active ? "badge bg-success" : "badge bg-secondary",
                f.active ? "Active" : "Resolved"));
            tr.appendChild(actTd);
            tr.appendChild(el("td", "small text-nowrap text-muted",
                f.firstSeen ? new Date(f.firstSeen).toLocaleDateString() : "—"));
            const detailTd = el("td");
            const btn = el("button", "btn btn-sm btn-outline-secondary", "Inspect");
            btn.addEventListener("click", () => openDetail(f.id));
            detailTd.appendChild(btn);
            tr.appendChild(detailTd);
            tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        wrap.appendChild(table);
        resultsArea.appendChild(wrap);

        // Pagination
        if (totalPages > 1) {
            const pg = el("nav", "");
            const ul = el("ul", "pagination pagination-sm");
            for (let i = 0; i < totalPages; i++) {
                const li = el("li", "page-item" + (i === page ? " active" : ""));
                const a = el("a", "page-link", String(i + 1));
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
        // Show modal
        const bsModal = new bootstrap.Modal(document.getElementById("finding-modal"));
        bsModal.show();
        try {
            const f = await apiFetch("/api/findings/" + id);
            title.textContent = f.title;
            body.innerHTML = "";

            const dl = el("dl", "row mb-0");
            function dd(label, value) {
                dl.appendChild(el("dt", "col-sm-3", label));
                const d = el("dd", "col-sm-9");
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
                body.appendChild(el("h6", "mt-3 mb-1", "Evidence JSON"));
                const pre = el("pre", "bg-light p-2 rounded small");
                pre.style.maxHeight = "250px";
                pre.style.overflow = "auto";
                pre.textContent = (() => {
                    try { return JSON.stringify(JSON.parse(f.evidenceJson), null, 2); }
                    catch { return f.evidenceJson; }
                })();
                body.appendChild(pre);
            }
            const badge = el("div", "mt-2");
            badge.appendChild(el("span", "badge bg-warning text-dark", "SAMPLE DATA"));
            body.appendChild(badge);
        } catch (err) {
            body.innerHTML = "";
            body.appendChild(el("div", "alert alert-danger", "Failed to load finding: " + err.message));
        }
    }

    btnFilter.addEventListener("click", () => load(0));
    btnReset.addEventListener("click", () => {
        [selCategory, selSeverity, selActive].forEach(s => s.value = "");
        [inpRuleId, inpEntity, inpQ].forEach(i => i.value = "");
        load(0);
    });
    // Enter in any input triggers filter
    [inpRuleId, inpEntity, inpQ].forEach(i =>
        i.addEventListener("keydown", e => { if (e.key === "Enter") load(0); }));

    await load(0);
}
