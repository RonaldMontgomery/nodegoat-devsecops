// Dashboard "Portfolio Performance Statistics": an area chart drawn as plain SVG.
// Replaces Morris.js + Raphael, which generated code at runtime and so could not run
// under the Content Security Policy (script-src 'self'). Builds DOM nodes only; no
// innerHTML, no runtime code generation, no external code.
"use strict";

(() => {
    const container = document.getElementById("portfolio-chart");
    if (!container) return;

    const SVG = "http://www.w3.org/2000/svg";
    const year = new Date().getFullYear();
    // Synthetic demo data (same series the original Morris chart showed): month-end balances.
    const balances = [
        1020, 3000, 5470, 7000, 7920, 12990, 15000, 16820,
        15592, 14250, 18999, 19000, 20778, 23001, 30001, 34500, 40987, 38908, 39000, 39125,
        50200, 56002, 60888, 70897, 79330, 80993, 84000, 82098, 86044, 89000, 89925
    ];
    // First point: May three years ago; one point per month.
    const points = balances.map((balance, i) => ({
        date: new Date(year - 3, 4 + i, 1),
        balance
    }));

    const el = (name, attrs, text) => {
        const node = document.createElementNS(SVG, name);
        Object.entries(attrs).forEach(([key, value]) => node.setAttribute(key, String(value)));
        if (text !== undefined) node.textContent = text;
        return node;
    };
    const money = value => "$" + Math.round(value).toLocaleString("en-US");
    const month = date => date.toLocaleDateString("en-US", { month: "short", year: "numeric" });

    const draw = () => {
        container.replaceChildren();
        const width = Math.max(container.clientWidth, 320);
        const height = 300;
        const pad = { top: 15, right: 20, bottom: 35, left: 70 };
        const plotW = width - pad.left - pad.right;
        const plotH = height - pad.top - pad.bottom;
        const max = Math.ceil(Math.max(...balances) / 20000) * 20000;
        const x = i => pad.left + (i / (points.length - 1)) * plotW;
        const y = v => pad.top + plotH - (v / max) * plotH;

        const first = month(points[0].date);
        const last = month(points[points.length - 1].date);
        const svg = el("svg", {
            width, height, viewBox: `0 0 ${width} ${height}`, role: "img",
            "aria-label": `Portfolio balance from ${first} to ${last}, ` +
                `rising to ${money(balances[balances.length - 1])}`
        });

        for (let v = 0; v <= max; v += max / 4) {
            svg.appendChild(el("line", { x1: pad.left, x2: width - pad.right, y1: y(v), y2: y(v), stroke: "#e5e5e5" }));
            svg.appendChild(el("text", {
                x: pad.left - 8, y: y(v) + 4, "text-anchor": "end", "font-size": 12, fill: "#777"
            }, money(v)));
        }
        points.forEach((p, i) => {
            if (i % 6 === 0 || i === points.length - 1) {
                svg.appendChild(el("text", {
                    x: x(i), y: height - 10, "text-anchor": "middle", "font-size": 12, fill: "#777"
                }, month(p.date)));
            }
        });

        const line = points.map((p, i) => `${x(i)},${y(p.balance)}`).join(" ");
        const base = y(0);
        svg.appendChild(el("polygon", {
            points: `${x(0)},${base} ${line} ${x(points.length - 1)},${base}`, fill: "#0b62a4", "fill-opacity": 0.25
        }));
        svg.appendChild(el("polyline", { points: line, fill: "none", stroke: "#0b62a4", "stroke-width": 2 }));
        points.forEach((p, i) => {
            const dot = el("circle", { cx: x(i), cy: y(p.balance), r: 3, fill: "#0b62a4" });
            dot.appendChild(el("title", {}, `${month(p.date)}: ${money(p.balance)}`));
            svg.appendChild(dot);
        });

        container.appendChild(svg);
    };

    draw();
    let resizeTimer;
    window.addEventListener("resize", () => {
        clearTimeout(resizeTimer);
        resizeTimer = setTimeout(draw, 150);
    });
})();
