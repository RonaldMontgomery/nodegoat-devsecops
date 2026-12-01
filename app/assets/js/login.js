"use strict";

// Warn when cookies are disabled (login needs the session cookie).
// Kept in a file (not inline) so the CSP can forbid inline scripts; no jQuery.
const areCookiesEnabled = () => {
    const cookieEnabled = navigator.cookieEnabled;

    // When cookieEnabled flag is present and false then cookies are disabled.
    if (!cookieEnabled) return false;

    // try to set a test cookie if we can't see any cookies and we're using
    // either a browser that doesn't support navigator.cookieEnabled
    // or IE (which always returns true for navigator.cookieEnabled)
    if (!document.cookie && cookieEnabled === null) {
        document.cookie = "testcookie=1";

        if (!document.cookie) return false;

        document.cookie = "testcookie=; expires=" + new Date(0).toUTCString();
    }

    return true;
};

document.addEventListener("DOMContentLoaded", () => {
    const wrapper = document.getElementById("page-wrapper");
    if (areCookiesEnabled() || !wrapper) return;

    const row = document.createElement("div");
    row.className = "row";
    const col = document.createElement("div");
    col.className = "col-lg-12";
    const alert = document.createElement("div");
    alert.className = "alert alert-danger";
    alert.textContent = "Cookies are not enabled on your browser. " +
        "Please enable cookies in your browser preferences to continue.";
    col.appendChild(alert);
    row.appendChild(col);
    wrapper.prepend(row);
});
