/**
 * pages/auth.js - Sign In & User Registration Views
 */
import { el, login, register, resetSessionState } from "../core.js";

export function renderLogin(container) {
    resetSessionState();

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

export function renderRegister(container) {
    const usernameInput = el("input", {
        type: "text",
        class: "form-control",
        id: "reg-username",
        required: "true",
        minlength: "3",
        maxlength: "30",
        autocomplete: "username"
    });

    const emailInput = el("input", {
        type: "email",
        class: "form-control",
        id: "reg-email",
        required: "true",
        autocomplete: "email"
    });

    const passwordInput = el("input", {
        type: "password",
        class: "form-control",
        id: "reg-password",
        required: "true",
        minlength: "10",
        autocomplete: "new-password"
    });

    const submitBtn = el("button", {
        type: "submit",
        class: "btn btn-primary w-100 py-2 fw-semibold"
    }, "Create Account");

    const form = el("form", {
        onsubmit: async (e) => {
            e.preventDefault();
            submitBtn.disabled = true;
            submitBtn.textContent = "Registering...";
            try {
                await register(usernameInput.value.trim(), emailInput.value.trim(), passwordInput.value);
                window.location.hash = "#/login";
            } catch (err) {
                submitBtn.disabled = false;
                submitBtn.textContent = "Create Account";
            }
        }
    },
        el("div", { class: "mb-3" },
            el("label", { for: "reg-username", class: "form-label text-light" }, "Username"),
            usernameInput,
            el("div", { class: "form-text text-muted small" }, "3-30 characters, alphanumeric, underscores, hyphens.")
        ),
        el("div", { class: "mb-3" },
            el("label", { for: "reg-email", class: "form-label text-light" }, "Email Address"),
            emailInput
        ),
        el("div", { class: "mb-4" },
            el("label", { for: "reg-password", class: "form-label text-light" }, "Password"),
            passwordInput,
            el("div", { class: "form-text text-muted small" }, "Minimum 10 characters, including at least one letter and one number.")
        ),
        submitBtn
    );

    container.replaceChildren(
        el("div", { class: "row justify-content-center pt-4" },
            el("div", { class: "col-md-6 col-lg-5" },
                el("div", { class: "card shadow-lg p-4" },
                    el("div", { class: "text-center mb-4" },
                        el("h3", { class: "fw-bold text-light" }, "Register Account"),
                        el("p", { class: "text-muted small" }, "Create a standard USER account to explore the prototype")
                    ),
                    form,
                    el("div", { class: "text-center mt-3 small text-muted" },
                        "Already have an account? ",
                        el("a", { href: "#/login", class: "text-primary text-decoration-none" }, "Sign In")
                    )
                )
            )
        )
    );
}
