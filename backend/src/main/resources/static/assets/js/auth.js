/**
 * auth.js - Client-Side Authentication State Manager
 */
import { apiRequest } from "./api.js";
import { showToast } from "./ui.js";

let currentUser = null;

export async function checkAuth() {
    try {
        const user = await apiRequest("/api/auth/me");
        currentUser = user;
        updateAuthUI(user);
        return user;
    } catch (e) {
        currentUser = null;
        updateAuthUI(null);
        return null;
    }
}

export function getCurrentUser() {
    return currentUser;
}

export async function login(username, password) {
    const user = await apiRequest("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password })
    });
    currentUser = user;
    updateAuthUI(user);
    showToast("Success", `Welcome back, ${user.username}!`, "success");
    return user;
}

export async function register(username, email, password) {
    const user = await apiRequest("/api/auth/register", {
        method: "POST",
        body: JSON.stringify({ username, email, password })
    });
    showToast("Registration Complete", "Account created successfully. Please log in.", "success");
    return user;
}

export async function logout() {
    try {
        await apiRequest("/api/auth/logout", { method: "POST" });
    } finally {
        currentUser = null;
        updateAuthUI(null);
        showToast("Signed Out", "You have been logged out.", "info");
        window.location.hash = "#/login";
    }
}

function updateAuthUI(user) {
    const userDisplay = document.getElementById("user-display");
    const currentUsername = document.getElementById("current-username");
    const currentRoleBadge = document.getElementById("current-role-badge");
    const btnLogout = document.getElementById("btn-logout");
    const authButtons = document.getElementById("auth-buttons");

    if (user) {
        if (userDisplay) userDisplay.classList.remove("d-none");
        if (currentUsername) currentUsername.textContent = user.username;
        if (currentRoleBadge) {
            currentRoleBadge.textContent = user.role;
            currentRoleBadge.className = `badge ms-1 ${user.role === "ADMIN" ? "bg-danger" : "bg-info text-dark"}`;
        }
        if (btnLogout) btnLogout.classList.remove("d-none");
        if (authButtons) authButtons.classList.add("d-none");
    } else {
        if (userDisplay) userDisplay.classList.add("d-none");
        if (btnLogout) btnLogout.classList.add("d-none");
        if (authButtons) authButtons.classList.remove("d-none");
    }
}
