/**
 * pages/placeholder.js - Standardized Educational Prototype Placeholder
 */
import { el } from "../ui.js";

export function renderPlaceholder(container, title, description, modulePhase) {
    container.replaceChildren(
        el("div", { class: "py-3" },
            el("div", { class: "d-flex justify-content-between align-items-center mb-4 pb-2 border-bottom border-secondary" },
                el("h2", { class: "h3 text-light m-0" }, title),
                el("span", { class: "badge bg-secondary" }, `Phase: ${modulePhase}`)
            ),
            el("div", { class: "placeholder-card my-4" },
                el("div", { class: "fs-1 text-primary mb-3" }, "⚙️"),
                el("h4", { class: "text-light mb-2" }, "Module Scheduled for Implementation"),
                el("p", { class: "text-muted max-w-600 mx-auto mb-4" }, description),
                el("div", { class: "alert alert-info d-inline-block text-start small border-info" },
                    el("strong", {}, "Implementation Note: "),
                    "This view is currently in baseline placeholder state as specified in BUILD_SPEC.txt (Task 01.4). " +
                    "Real endpoints and interactive tables will be mounted during their respective implementation phase."
                )
            )
        )
    );
}
