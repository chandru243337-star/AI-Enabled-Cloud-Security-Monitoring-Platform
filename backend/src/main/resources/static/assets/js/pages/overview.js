/**
 * pages/overview.js - Executive Dashboard, Grounded Security Assistant & Audit/Reports
 */
import { apiFetch, dom } from "../core.js";

// ============================================================================
// Security Operations Dashboard
// ============================================================================

export async function renderDashboard(container) {
    container.innerHTML = "";
    const hdr = dom("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(dom("h2", "h4 mb-0", "Security Operations Dashboard"));
    hdr.appendChild(dom("span", "badge bg-info text-dark", "SAMPLE DATA"));
    container.appendChild(hdr);

    const box = dom("div", "");
    container.appendChild(box);

    try {
        const s = await apiFetch("/api/dashboard/summary");
        const row = dom("div", "row g-3 mb-4");
        [
            ["Total Logs", s.totalLogs],
            ["Active Findings", s.activeFindings],
            ["Open Alerts", s.openAlerts],
            ["Open Incidents", s.openIncidents],
            ["NIST Compliance", s.compliancePercent + "%"]
        ].forEach(([label, val]) => {
            const col = dom("div", "col-md");
            const card = dom("div", "card shadow-sm p-3 text-center");
            card.appendChild(dom("div", "text-muted small", label));
            card.appendChild(dom("div", "fs-4 fw-bold", String(val)));
            col.appendChild(card);
            row.appendChild(col);
        });
        box.appendChild(row);

        const sevCard = dom("div", "card shadow-sm p-3");
        sevCard.appendChild(dom("h6", "mb-2", "Active Findings by Severity"));
        const sevRow = dom("div", "d-flex gap-3 flex-wrap");
        Object.entries(s.findingsBySeverity || {}).forEach(([k, v]) => {
            sevRow.appendChild(dom("span", "badge bg-secondary p-2", `${k}: ${v}`));
        });
        sevCard.appendChild(sevRow);
        box.appendChild(sevCard);
    } catch (e) {
        box.appendChild(dom("div", "alert alert-danger", "Failed to load dashboard: " + e.message));
    }
}

// ============================================================================
// Grounded Security Assistant
// ============================================================================

export async function renderAssistant(container) {
    container.innerHTML = "";
    const hdr = dom("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(dom("h2", "h4 mb-0", "Grounded Security Assistant"));
    hdr.appendChild(dom("span", "badge bg-secondary", "FALLBACK MODE"));
    container.appendChild(hdr);

    const form = dom("div", "input-group mb-3");
    const inp = dom("input", "form-control");
    inp.placeholder = "Ask about summary, alerts, incidents, compliance, CSPM, INTR-001, or an IP...";
    const btn = dom("button", "btn btn-primary", "Ask");
    form.appendChild(inp);
    form.appendChild(btn);
    container.appendChild(form);

    const out = dom("div", "");
    container.appendChild(out);

    async function ask() {
        const q = inp.value.trim();
        if (!q) return;
        out.innerHTML = "<div class='text-muted'>Querying local data...</div>";
        try {
            const res = await apiFetch("/api/assistant/ask", {
                method: "POST",
                body: JSON.stringify({ question: q })
            });
            out.innerHTML = "";
            const card = dom("div", "card shadow-sm p-3");
            card.appendChild(dom("p", "mb-2", res.answer));
            card.appendChild(dom("div", "text-muted small", res.disclaimer));
            out.appendChild(card);
        } catch (e) {
            out.innerHTML = "";
            out.appendChild(dom("div", "alert alert-danger", "Error: " + e.message));
        }
    }

    btn.addEventListener("click", ask);
    inp.addEventListener("keydown", e => { if (e.key === "Enter") ask(); });
}

// ============================================================================
// Audit Trail & Report Exports
// ============================================================================

export async function renderReports(container) {
    container.innerHTML = "";
    const hdr = dom("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(dom("h2", "h4 mb-0", "Audit Trail & Report Exports"));
    const dlBtn = dom("a", "btn btn-sm btn-primary", "Export Findings CSV");
    dlBtn.href = "/api/reports/findings.csv";
    hdr.appendChild(dlBtn);
    container.appendChild(hdr);

    const box = dom("div", "");
    container.appendChild(box);
    try {
        const logs = await apiFetch("/api/reports/audit");
        const card = dom("div", "card shadow-sm");
        card.appendChild(dom("div", "card-header fw-semibold bg-white", `Audit Log (${logs.length} entries)`));
        const ul = dom("ul", "list-group list-group-flush");
        logs.slice(-25).reverse().forEach(l => {
            const li = dom("li", "list-group-item small d-flex justify-content-between");
            li.appendChild(dom("span", "", `${l.actor} — ${l.action} (${l.details || ""})`));
            li.appendChild(dom("span", "text-muted", new Date(l.createdAt).toLocaleString()));
            ul.appendChild(li);
        });
        card.appendChild(ul);
        box.appendChild(card);
    } catch (e) {
        box.appendChild(dom("div", "alert alert-danger", "Failed to load audit log: " + e.message));
    }
}
