/**
 * pages/detection.js — Rule-Based Anomaly & Intrusion Detection (03.2 / 03.3)
 */
import { apiFetch } from "../api.js";
import { getCurrentUser } from "../auth.js";

function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
}

export async function renderDetection(container) {
    container.innerHTML = "";
    const user = getCurrentUser();
    const isAdmin = user && user.role === "ADMIN";

    const hdr = el("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(el("h2", "h4 mb-0", "Rule-Based Threat Detection"));
    if (isAdmin) {
        const btnRun = el("button", "btn btn-primary btn-sm", "Run Detection (All Logs)");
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

    const rulesBox = el("div", "mb-4");
    const runsBox = el("div", "mb-4");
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
            rulesBox.appendChild(el("div", "alert alert-danger", "Failed to load detection data: " + e.message));
        }
    }

    function renderRules(rules) {
        rulesBox.innerHTML = "";
        const card = el("div", "card shadow-sm");
        card.appendChild(el("div", "card-header fw-semibold bg-white", `Detection Rules (${rules.length})`));
        const tbl = el("table", "table table-sm table-hover mb-0 align-middle");
        const thead = el("thead", "table-light");
        const hr = el("tr");
        ["Rule ID", "Name", "Category", "Severity", "Enabled", "Description"].forEach(h => hr.appendChild(el("th", "", h)));
        thead.appendChild(hr);
        tbl.appendChild(thead);

        const tbody = el("tbody");
        rules.forEach(r => {
            const tr = el("tr");
            tr.appendChild(el("td", "fw-semibold", r.ruleId));
            tr.appendChild(el("td", "", r.name));
            tr.appendChild(el("td", "small", r.category));
            tr.appendChild(el("td", "", r.severity));
            tr.appendChild(el("td", "", r.enabled ? "Yes" : "No"));
            tr.appendChild(el("td", "small text-muted", r.description));
            tbody.appendChild(tr);
        });
        tbl.appendChild(tbody);
        card.appendChild(tbl);
        rulesBox.appendChild(card);
    }

    function renderRuns(runs) {
        runsBox.innerHTML = "";
        const card = el("div", "card shadow-sm");
        card.appendChild(el("div", "card-header fw-semibold bg-white", `Recent Detection Runs (${runs.length})`));
        const ul = el("ul", "list-group list-group-flush");
        if (runs.length === 0) {
            ul.appendChild(el("li", "list-group-item text-muted", "No detection runs yet."));
        } else {
            runs.slice(0, 10).forEach(run => {
                const li = el("li", "list-group-item d-flex justify-content-between small");
                li.appendChild(el("span", "", `Run #${run.id} (${run.scope}) — ${run.logsScanned} logs, +${run.findingsCreated} findings`));
                li.appendChild(el("span", "badge bg-success", run.status));
                ul.appendChild(li);
            });
        }
        card.appendChild(ul);
        runsBox.appendChild(card);
    }

    await load();
}
