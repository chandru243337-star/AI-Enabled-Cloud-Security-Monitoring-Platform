/**
 * pages/login.js - Secure Authentication View
 */
import { el, showToast } from "../ui.js";
import { login } from "../auth.js";

export function renderLogin(container) {
    const usernameInput = el("input", {
        type: "text",
        class: "form-control",
        id: "login-username",
        required: "true",
        autocomplete: "username"
    });

    const passwordInput = el("input", {
        type: "password",
        class: "form-control",
        id: "login-password",
        required: "true",
        autocomplete: "current-password"
    });

    const submitBtn = el("button", {
        type: "submit",
        class: "btn btn-primary w-100 py-2 fw-semibold"
    }, "Sign In");

    const form = el("form", {
        onsubmit: async (e) => {
            e.preventDefault();
            submitBtn.disabled = true;
            submitBtn.textContent = "Authenticating...";
            try {
                await login(usernameInput.value.trim(), passwordInput.value);
                window.location.hash = "#/dashboard";
            } catch (err) {
                submitBtn.disabled = false;
                submitBtn.textContent = "Sign In";
            }
        }
    },
        el("div", { class: "mb-3" },
            el("label", { for: "login-username", class: "form-label text-light" }, "Username"),
            usernameInput
        ),
        el("div", { class: "mb-4" },
            el("label", { for: "login-password", class: "form-label text-light" }, "Password"),
            passwordInput
        ),
        submitBtn
    );

    container.replaceChildren(
        el("div", { class: "row justify-content-center pt-5" },
            el("div", { class: "col-md-5 col-lg-4" },
                el("div", { class: "card shadow-lg p-4" },
                    el("div", { class: "text-center mb-4" },
                        el("h3", { class: "fw-bold text-light" }, "Platform Sign In"),
                        el("p", { class: "text-muted small" }, "Authenticate to access security analytics")
                    ),
                    form,
                    el("div", { class: "text-center mt-3 small text-muted" },
                        "Don't have an account? ",
                        el("a", { href: "#/register", class: "text-primary text-decoration-none" }, "Register here")
                    )
                )
            )
        )
    );
}
