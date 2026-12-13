"use strict";

// Installs the Gitleaks pre-commit hook in this clone. Runs automatically on `npm install`
// and `npm ci` through the "prepare" script in package.json.
//
// Why: Git never copies hooks when a repository is cloned, so the hook declared in
// .pre-commit-config.yaml exists only after `pre-commit install` in each clone. On
// 2026-12-13 a self-attack test showed it had never been installed in the working clone,
// and a fake token was committed without complaint (threat T12, case 11). CI (Gitleaks and
// Semgrep) still blocked it; this script makes the local layer follow every clone.
//
// Never fails an install: skipped in CI (CI checks every push anyway), skipped where there is
// no .git (Docker builds use --ignore-scripts and exclude .git), and only warns when
// pre-commit itself is missing.
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");

if (process.env.CI || !fs.existsSync(".git")) {
    process.exit(0);
}

const result = spawnSync("pre-commit", ["install"], { stdio: "inherit" });
if (result.error || result.status !== 0) {
    console.warn(
        "WARNING: the Gitleaks pre-commit hook is NOT installed in this clone. " +
            "Install pre-commit (pip install pre-commit), then run: pre-commit install"
    );
}
