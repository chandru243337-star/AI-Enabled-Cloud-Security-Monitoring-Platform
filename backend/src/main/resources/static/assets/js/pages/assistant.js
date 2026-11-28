/**
 * pages/assistant.js — Grounded Security Assistant (04.4)
 */
import { apiFetch } from "../api.js";

function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
}

export async function renderAssistant(container) {
    container.innerHTML = "";
    const hdr = el("div", "d-flex justify-content-between align-items-center mb-3");
    hdr.appendChild(el("h2", "h4 mb-0", "Grounded Security Assistant"));
    hdr.appendChild(el("span", "badge bg-secondary", "FALLBACK MODE"));
    container.appendChild(hdr);

    const form = el("div", "input-group mb-3");
    const inp = el("input", "form-control");
    inp.placeholder = "Ask about summary, alerts, incidents, compliance, CSPM, INTR-001, or an IP...";
    const btn = el("button", "btn btn-primary", "Ask");
    form.appendChild(inp);
    form.appendChild(btn);
    container.appendChild(form);

    const out = el("div", "");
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
            const card = el("div", "card shadow-sm p-3");
            card.appendChild(el("p", "mb-2", res.answer));
            card.appendChild(el("div", "text-muted small", res.disclaimer));
            out.appendChild(card);
        } catch (e) {
            out.innerHTML = "";
            out.appendChild(el("div", "alert alert-danger", "Error: " + e.message));
        }
    }

    btn.addEventListener("click", ask);
    inp.addEventListener("keydown", e => { if (e.key === "Enter") ask(); });
}
