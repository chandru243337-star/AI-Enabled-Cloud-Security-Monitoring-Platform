/**
 * router.js - Hash Routing and Navigation Controller
 */
import { checkAuth, getCurrentUser, logout } from "./auth.js";
import { renderPlaceholder } from "./pages/placeholder.js";
import { renderLogin } from "./pages/login.js";
import { renderRegister } from "./pages/register.js";
import { renderLogs } from "./pages/logs.js";
import { renderCspm } from "./pages/cspm.js";
import { renderCompliance } from "./pages/compliance.js";
import { renderFindings } from "./pages/findings.js";

const routes = {
    "/dashboard": {
        title: "Security Operations Dashboard",
        render: (c) => renderPlaceholder(c, "📊 Security Operations Dashboard", "High-level visual metrics including 24h event ingestion, findings by severity, and active security incidents.", "Phase 4")
    },
    "/logs": {
        title: "Normalized Cloud Logs",
        render: (c) => renderLogs(c)
    },
    "/cspm": {
        title: "Cloud Security Posture Management",
        render: (c) => renderCspm(c)
    },
    "/compliance": {
        title: "NIST CSF 2.0 Compliance Checklist",
        render: (c) => renderCompliance(c)
    },
    "/findings": {
        title: "Security Findings",
        render: (c) => renderFindings(c)
    },
    "/detection": {
        title: "Threat Detection Engine",
        render: (c) => renderPlaceholder(c, "🔍 Threat Detection Engine", "Explainable rule-based anomaly (ANOM-001..003) and intrusion (INTR-001..007) detection rules.", "Phase 3")
    },
    "/network": {
        title: "VPC Network Traffic Analysis",
        render: (c) => renderPlaceholder(c, "🌐 Network Traffic Analysis", "Aggregated VPC flow statistics, top talkers, destination ports, and protocol traffic breakdown.", "Phase 3")
    },
    "/alerts": {
        title: "Security Alerts",
        render: (c) => renderPlaceholder(c, "🚨 Security Alerts", "Correlated security event alerts filtered by minimum severity threshold with status lifecycle tracking.", "Phase 4")
    },
    "/incidents": {
        title: "Incident Response Management",
        render: (c) => renderPlaceholder(c, "📁 Incident Response Management", "Multi-alert incident investigation tracking, assignee ownership, and audit timelines.", "Phase 4")
    },
    "/response": {
        title: "Simulated Automated Response",
        render: (c) => renderPlaceholder(c, "⚡ Simulated Automated Response", "Admin-approved two-person rule simulation actions (IP block, account flag) with reversible execution.", "Phase 4")
    },
    "/assistant": {
        title: "Grounded Security Assistant",
        render: (c) => renderPlaceholder(c, "🤖 Grounded Security Assistant", "Grounded query interface for natural language exploration of logs, findings, and alerts.", "Phase 4")
    },
    "/reports": {
        title: "Audit Trail & Report Exports",
        render: (c) => renderPlaceholder(c, "📑 Audit Trail & Report Exports", "System audit trails, printable executive summary, and injection-safe CSV export generation.", "Phase 4")
    },
    "/login": {
        title: "Sign In",
        render: (c) => renderLogin(c),
        public: true
    },
    "/register": {
        title: "Create Account",
        render: (c) => renderRegister(c),
        public: true
    }
};

async function updateSystemHealth() {
    const indicator = document.getElementById("health-indicator");
    if (!indicator) return;

    try {
        const resp = await fetch("/api/health");
        if (resp.ok) {
            const data = await resp.json();
            indicator.textContent = `System: ${data.status} | DB: ${data.database}`;
            indicator.className = data.status === "UP" && data.database === "UP" ?
                "badge bg-success" : "badge bg-warning text-dark";
        } else {
            indicator.textContent = "System: Degraded";
            indicator.className = "badge bg-danger";
        }
    } catch (e) {
        indicator.textContent = "System: Offline";
        indicator.className = "badge bg-danger";
    }
}

async function handleRoute() {
    const hash = window.location.hash.slice(1) || "/dashboard";
    const path = hash.split("?")[0];
    const appContainer = document.getElementById("app");
    if (!appContainer) return;

    const user = await checkAuth();
    const route = routes[path] || routes["/dashboard"];

    // Update active nav styling
    document.querySelectorAll("#nav-links .nav-link").forEach(link => {
        const routeName = link.getAttribute("data-route");
        if (path === `/${routeName}`) {
            link.classList.add("active");
        } else {
            link.classList.remove("active");
        }
    });

    // Guard non-public routes if unauthenticated
    if (!route.public && !user) {
        window.location.hash = "#/login";
        return;
    }

    // Redirect away from login/register if already authenticated
    if (route.public && user) {
        window.location.hash = "#/dashboard";
        return;
    }

    document.title = `${route.title} - Cloud Security Monitor`;
    route.render(appContainer);
}

// Global initialization
window.addEventListener("DOMContentLoaded", () => {
    const btnLogout = document.getElementById("btn-logout");
    if (btnLogout) {
        btnLogout.addEventListener("click", () => logout());
    }

    updateSystemHealth();
    setInterval(updateSystemHealth, 30000);

    window.addEventListener("hashchange", handleRoute);
    handleRoute();
});
