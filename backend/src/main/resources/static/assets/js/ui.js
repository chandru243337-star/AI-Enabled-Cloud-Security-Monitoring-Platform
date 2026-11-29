/**
 * ui.js - Secure DOM Creation and Presentation Utilities
 * Strict security rule: User and API data must ONLY be rendered via textContent/DOM APIs.
 */

export function el(tag, attrs = {}, ...children) {
    const element = document.createElement(tag);

    for (const [key, val] of Object.entries(attrs || {})) {
        if (key.startsWith("on") && typeof val === "function") {
            const eventName = key.substring(2).toLowerCase();
            element.addEventListener(eventName, val);
        } else if (key === "className" || key === "class") {
            element.className = val;
        } else if (key === "dataset" && typeof val === "object") {
            Object.assign(element.dataset, val);
        } else if (val !== null && val !== undefined) {
            element.setAttribute(key, val);
        }
    }

    for (const child of children.flat()) {
        if (child === null || child === undefined) continue;
        if (typeof child === "string" || typeof child === "number") {
            element.appendChild(document.createTextNode(String(child)));
        } else if (child instanceof Node) {
            element.appendChild(child);
        }
    }

    return element;
}

export function createBadge(text, className = "bg-secondary") {
    return el("span", { class: `badge ${className}` }, text);
}

export function createSeverityBadge(severity) {
    const sev = (severity || "INFO").toUpperCase();
    return el("span", { class: `badge badge-severity-${sev}` }, sev);
}

export function createProvenanceBadge(provenance) {
    const prov = (provenance || "SAMPLE").toUpperCase();
    const label = prov === "AWS" ? "AWS (read-only)" : prov === "SAMPLE" ? "SAMPLE / SIMULATED" : prov;
    return el("span", { class: `badge badge-provenance-${prov}` }, label);
}

export function showToast(title, message, type = "info") {
    const container = document.getElementById("toast-container");
    if (!container) return;

    const bgClass = type === "error" ? "bg-danger text-white" :
                    type === "success" ? "bg-success text-white" : "bg-dark text-light";

    const toastEl = el("div", { class: `toast align-items-center border-0 mb-2 ${bgClass}`, role: "alert", "aria-live": "assertive", "aria-atomic": "true" },
        el("div", { class: "d-flex" },
            el("div", { class: "toast-body" },
                el("strong", {}, title + ": "),
                message
            ),
            el("button", {
                type: "button",
                class: "btn-close btn-close-white me-2 m-auto",
                "data-bs-dismiss": "toast",
                "aria-label": "Close"
            })
        )
    );

    container.appendChild(toastEl);
    if (window.bootstrap && window.bootstrap.Toast) {
        const bsToast = new window.bootstrap.Toast(toastEl, { delay: 4000 });
        bsToast.show();
        toastEl.addEventListener("hidden.bs.toast", () => toastEl.remove());
    } else {
        setTimeout(() => toastEl.remove(), 4000);
    }
}

export function showLoading(container, text = "Loading data...") {
    container.replaceChildren(
        el("div", { class: "text-center my-5 py-5" },
            el("div", { class: "spinner-border text-primary", role: "status" },
                el("span", { class: "visually-hidden" }, "Loading...")
            ),
            el("div", { class: "mt-3 text-muted small" }, text)
        )
    );
}

export function showEmpty(container, message = "No records found.") {
    container.replaceChildren(
        el("div", { class: "placeholder-card my-4" },
            el("div", { class: "fs-2 text-muted mb-2" }, "📭"),
            el("h5", { class: "text-light" }, "No Data Available"),
            el("p", { class: "text-muted mb-0 small" }, message)
        )
    );
}

export function showError(container, message = "An error occurred while loading this view.") {
    container.replaceChildren(
        el("div", { class: "alert alert-danger my-4 d-flex align-items-center gap-2" },
            el("span", { class: "fs-4" }, "⚠️"),
            el("div", {},
                el("strong", {}, "Error: "),
                message
            )
        )
    );
}
