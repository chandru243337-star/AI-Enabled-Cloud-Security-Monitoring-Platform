/**
 * pages/network.js — VPC Network Traffic Analysis (03.4)
 */
import { apiFetch } from "../api.js";

function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
}

export async function renderNetwork(container) {
    container.innerHTML = "";
    const hdr = el("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(el("h2", "h4 mb-0", "VPC Network Traffic Analysis"));
    hdr.appendChild(el("span", "badge bg-info text-dark", "SAMPLE FLOWS (No Packet Inspection)"));
    container.appendChild(hdr);

    const filterRow = el("div", "row g-2 mb-3");
    const inpSrc = el("input", "form-control form-control-sm");
    inpSrc.placeholder = "Source IP";
    const inpDst = el("input", "form-control form-control-sm");
    inpDst.placeholder = "Dest IP";
    const selOutcome = el("select", "form-select form-select-sm");
    ["", "ALLOWED", "DENIED"].forEach(o => {
        const opt = el("option", "", o || "All Outcomes");
        opt.value = o;
        selOutcome.appendChild(opt);
    });
    const btnGo = el("button", "btn btn-sm btn-primary", "Apply");

    [inpSrc, inpDst, selOutcome].forEach(c => {
        const col = el("div", "col-md-2");
        col.appendChild(c);
        filterRow.appendChild(col);
    });
    const colB = el("div", "col-md-auto");
    colB.appendChild(btnGo);
    filterRow.appendChild(colB);
    container.appendChild(filterRow);

    const content = el("div", "");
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
            content.appendChild(el("div", "alert alert-danger", "Failed to load network summary: " + err.message));
        }
    }

    function renderSummary(s) {
        content.innerHTML = "";
        const kpis = el("div", "row g-3 mb-4");
        [
            ["Total Flows", s.totalFlows],
            ["Total Bytes", s.totalBytes !== null ? s.totalBytes.toLocaleString() : "N/A"],
            ["Allowed", s.allowedCount],
            ["Denied", s.deniedCount]
        ].forEach(([label, val]) => {
            const col = el("div", "col-md-3");
            const card = el("div", "card shadow-sm p-3 text-center");
            card.appendChild(el("div", "text-muted small", label));
            card.appendChild(el("div", "fs-4 fw-bold", String(val)));
            col.appendChild(card);
            kpis.appendChild(col);
        });
        content.appendChild(kpis);

        if (s.topTalkers) {
            const card = el("div", "card shadow-sm mb-3");
            card.appendChild(el("div", "card-header fw-semibold bg-white", "Top Talkers (by bytes)"));
            const ul = el("ul", "list-group list-group-flush");
            s.topTalkers.forEach(t => {
                const li = el("li", "list-group-item d-flex justify-content-between");
                li.appendChild(el("span", "fw-semibold", t.sourceIp));
                li.appendChild(el("span", "text-muted small", `${t.bytes.toLocaleString()} bytes (${t.flows} flows)`));
                ul.appendChild(li);
            });
            card.appendChild(ul);
            content.appendChild(card);
        }

        if (s.unusualPatterns && s.unusualPatterns.length > 0) {
            const card = el("div", "card shadow-sm");
            card.appendChild(el("div", "card-header fw-semibold bg-white", "Unusual Network Patterns (Findings)"));
            const ul = el("ul", "list-group list-group-flush");
            s.unusualPatterns.forEach(f => {
                const li = el("li", "list-group-item d-flex justify-content-between");
                li.appendChild(el("span", "", `${f.ruleId}: ${f.title}`));
                li.appendChild(el("span", "badge bg-warning text-dark", f.severity));
                ul.appendChild(li);
            });
            card.appendChild(ul);
            content.appendChild(card);
        }
    }

    btnGo.addEventListener("click", load);
    await load();
}
