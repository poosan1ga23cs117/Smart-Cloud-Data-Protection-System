/**
 * ================================================================
 * IN-APP TOAST NOTIFICATION SYSTEM
 * Smart Cloud Data Protection System - Zero Trust Architecture
 * Replaces browser-native JavaScript alert() popups with modern,
 * non-blocking toast notifications.
 * ================================================================
 */

(function () {
    "use strict";

    let container = null;

    function getContainer() {
        if (!container || !document.body.contains(container)) {
            container = document.getElementById("toast-container");
            if (!container) {
                container = document.createElement("div");
                container.id = "toast-container";
                document.body.appendChild(container);
            }
        }
        return container;
    }

    // Clean, scalable SVG icons for Zero Trust Theme
    const ICONS = {
        success: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#22C55E" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6L9 17l-5-5"/></svg>',
        error: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#EF4444" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>',
        warning: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#F59E0B" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
        info: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#22D3EE" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>'
    };

    const TITLES = {
        success: "Success",
        error: "Security Alert / Error",
        warning: "Warning",
        info: "Information"
    };

    /**
     * Display a modern in-app toast notification.
     * @param {string} message - Notification text
     * @param {string} type - 'success' | 'error' | 'warning' | 'info'
     * @param {number} duration - Milliseconds before auto-dismiss (default: 4000)
     */
    window.showToast = function (message, type = "info", duration = 4000) {
        if (!message) return;

        const normalizedType = ["success", "error", "warning", "info"].includes(type)
            ? type
            : "info";

        const parent = getContainer();

        const toast = document.createElement("div");
        toast.className = `toast toast-${normalizedType}`;
        toast.setAttribute("role", "alert");
        toast.setAttribute("aria-live", "polite");

        const iconSvg = ICONS[normalizedType] || ICONS.info;
        const titleText = TITLES[normalizedType] || "Notification";

        toast.innerHTML = `
            <div class="toast-icon">${iconSvg}</div>
            <div class="toast-content">
                <div class="toast-title">${titleText}</div>
                <div class="toast-message"></div>
            </div>
            <button type="button" class="toast-close" aria-label="Dismiss notification">&times;</button>
            <div class="toast-progress"></div>
        `;

        // Safe text setting to prevent XSS
        toast.querySelector(".toast-message").textContent = message;

        const progress = toast.querySelector(".toast-progress");
        progress.style.transition = `width ${duration}ms linear`;
        progress.style.width = "100%";

        let dismissed = false;
        function dismiss() {
            if (dismissed) return;
            dismissed = true;
            toast.classList.add("toast-hiding");
            setTimeout(() => {
                if (toast.parentNode) {
                    toast.parentNode.removeChild(toast);
                }
            }, 300);
        }

        toast.querySelector(".toast-close").addEventListener("click", (e) => {
            e.stopPropagation();
            dismiss();
        });

        parent.appendChild(toast);

        // Animate the countdown progress bar
        requestAnimationFrame(() => {
            progress.style.width = "0%";
        });

        let timer = setTimeout(dismiss, duration);

        // Pause countdown on mouse hover
        toast.addEventListener("mouseenter", () => {
            clearTimeout(timer);
            progress.style.transition = "none";
        });
        toast.addEventListener("mouseleave", () => {
            timer = setTimeout(dismiss, 1500);
        });
    };

    // Global override to catch any remaining native alert() calls safely
    window.alert = function (message) {
        let detectedType = "info";
        const lower = String(message || "").toLowerCase();
        if (lower.includes("success") || lower.includes("uploaded") || lower.includes("unlocked") || lower.includes("activated")) {
            detectedType = "success";
        } else if (lower.includes("fail") || lower.includes("error") || lower.includes("blocked") || lower.includes("denied") || lower.includes("locked")) {
            detectedType = "error";
        } else if (lower.includes("warn") || lower.includes("select") || lower.includes("required") || lower.includes("invalid")) {
            detectedType = "warning";
        }
        window.showToast(message, detectedType, 4200);
    };

    // Shield-warning SVG icons for custom security modals
    const MODAL_ICONS = {
        danger: '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#EF4444" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>',
        warning: '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#F59E0B" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>',
        info: '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#22D3EE" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>'
    };

    /**
     * Reusable dark-themed Zero Trust security confirmation modal.
     * Replaces native confirm() and prompt() dialogs.
     * Resolves to:
     *   - boolean (true/false) when input is omitted
     *   - string / null when input is enabled
     */
    window.showSecurityModal = function (options) {
        const opts = options || {};
        const variant = ["danger", "warning", "info"].includes(opts.variant)
            ? opts.variant
            : "info";

        return new Promise((resolve) => {
            const overlay = document.createElement("div");
            overlay.className = "sec-modal-overlay";
            overlay.setAttribute("role", "dialog");
            overlay.setAttribute("aria-modal", "true");

            const modal = document.createElement("div");
            modal.className = `sec-modal sec-modal-${variant}`;

            modal.innerHTML = `
                <div class="sec-modal-header">
                    <div class="sec-modal-icon">${MODAL_ICONS[variant]}</div>
                    <div>
                        <h3 class="sec-modal-title"></h3>
                        <p class="sec-modal-subtitle"></p>
                    </div>
                </div>
                <div class="sec-modal-body">
                    <div class="sec-modal-message"></div>
                </div>
                <div class="sec-modal-actions">
                    <button type="button" class="sec-modal-btn sec-modal-btn-cancel"></button>
                    <button type="button" class="sec-modal-btn sec-modal-btn-confirm"></button>
                </div>
            `;

            modal.querySelector(".sec-modal-title").textContent =
                opts.title || "Security Confirmation";
            const subEl = modal.querySelector(".sec-modal-subtitle");
            if (opts.subtitle) {
                subEl.textContent = opts.subtitle;
            } else {
                subEl.style.display = "none";
            }

            const bodyEl = modal.querySelector(".sec-modal-body");
            modal.querySelector(".sec-modal-message").textContent =
                opts.message || "";

            if (opts.filename) {
                const fnEl = document.createElement("div");
                fnEl.className = "sec-modal-filename";
                fnEl.textContent = opts.filename;
                bodyEl.appendChild(fnEl);
            }

            if (opts.notice) {
                const noticeEl = document.createElement("div");
                noticeEl.className = "sec-modal-notice";
                noticeEl.textContent = opts.notice;
                bodyEl.appendChild(noticeEl);
            }

            let inputEl = null;
            if (opts.input) {
                inputEl = document.createElement("input");
                inputEl.type = "text";
                inputEl.className = "sec-modal-input";
                inputEl.placeholder = opts.inputPlaceholder || "Enter reason...";
                inputEl.value = opts.inputDefault || "";
                bodyEl.appendChild(inputEl);
            }

            const cancelBtn = modal.querySelector(".sec-modal-btn-cancel");
            const confirmBtn = modal.querySelector(".sec-modal-btn-confirm");
            cancelBtn.textContent = opts.cancelText || "Cancel";
            confirmBtn.textContent = opts.confirmText || "Confirm";

            let closed = false;
            function cleanup(result) {
                if (closed) return;
                closed = true;
                document.removeEventListener("keydown", onKey);
                if (overlay.parentNode) {
                    overlay.parentNode.removeChild(overlay);
                }
                resolve(result);
            }

            function onKey(e) {
                if (e.key === "Escape") {
                    cleanup(opts.input ? null : false);
                } else if (e.key === "Enter" && inputEl && document.activeElement === inputEl) {
                    e.preventDefault();
                    confirmBtn.click();
                }
            }

            cancelBtn.addEventListener("click", () => {
                cleanup(opts.input ? null : false);
            });

            overlay.addEventListener("click", (e) => {
                if (e.target === overlay) {
                    cleanup(opts.input ? null : false);
                }
            });

            confirmBtn.addEventListener("click", () => {
                if (inputEl) {
                    const val = inputEl.value.trim();
                    if (opts.inputRequired && !val) {
                        window.showToast("Please enter a justification reason.", "warning");
                        inputEl.focus();
                        return;
                    }
                    cleanup(val);
                } else {
                    cleanup(true);
                }
            });

            overlay.appendChild(modal);
            document.body.appendChild(overlay);
            document.addEventListener("keydown", onKey);

            if (inputEl) {
                inputEl.focus();
                inputEl.select();
            } else {
                cancelBtn.focus();
            }
        });
    };
})();
