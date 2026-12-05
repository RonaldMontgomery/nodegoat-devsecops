// Replaces the two Bootstrap 3 JavaScript behaviours this app uses, so Bootstrap's
// JS (and jQuery) are no longer shipped. Bootstrap's CSS still does the styling.
//   [data-toggle="collapse"]  navbar toggle and tutorial accordions
//   [data-toggle="dropdown"]  account menu and the login page's info menu
// No eval, no inline handlers: works under the CSP (script-src 'self').
"use strict";

(() => {
    const isShown = el => !el.classList.contains("collapse") || el.classList.contains("in");

    const setShown = (el, show) => {
        el.classList.add("collapse");
        el.classList.toggle("in", show);
    };

    const closeDropdowns = except => {
        document.querySelectorAll(".dropdown.open, .open > [data-toggle=\"dropdown\"]").forEach(el => {
            const item = el.classList.contains("dropdown") ? el : el.parentElement;
            if (item !== except) {
                item.classList.remove("open");
                const toggle = item.querySelector("[data-toggle=\"dropdown\"]");
                if (toggle) toggle.setAttribute("aria-expanded", "false");
            }
        });
    };

    document.addEventListener("click", event => {
        const collapseToggle = event.target.closest("[data-toggle=\"collapse\"]");
        if (collapseToggle) {
            event.preventDefault();
            const selector = collapseToggle.getAttribute("data-target") || collapseToggle.getAttribute("href");
            if (!selector || !selector.startsWith(".") && !selector.startsWith("#")) return;
            const targets = document.querySelectorAll(selector);
            const parentSelector = collapseToggle.getAttribute("data-parent");
            targets.forEach(target => {
                const show = !isShown(target);
                if (show && parentSelector) {
                    const parent = document.querySelector(parentSelector);
                    if (parent) {
                        parent.querySelectorAll(".panel-collapse").forEach(panel => {
                            if (panel !== target) setShown(panel, false);
                        });
                    }
                }
                setShown(target, show);
            });
            collapseToggle.setAttribute("aria-expanded", String(targets.length > 0 && isShown(targets[0])));
            return;
        }

        const dropdownToggle = event.target.closest("[data-toggle=\"dropdown\"]");
        if (dropdownToggle) {
            event.preventDefault();
            const item = dropdownToggle.parentElement;
            const open = !item.classList.contains("open");
            closeDropdowns(item);
            item.classList.toggle("open", open);
            dropdownToggle.setAttribute("aria-expanded", String(open));
            return;
        }

        // A click anywhere else (outside an open menu) closes open menus.
        if (!event.target.closest(".dropdown-menu")) closeDropdowns(null);
    });

    document.addEventListener("keydown", event => {
        if (event.key === "Escape") closeDropdowns(null);
    });
})();
