"use strict";

// Lab 3 unit tests for the Lab 2 secrets handling in config/env/all.js.
// Run with: npm run test:unit   (Node's built-in test runner, no extra dependencies)
// Each case loads the config in a fresh child process so environment changes are isolated.

const test = require("node:test");
const assert = require("node:assert");
const { spawnSync } = require("node:child_process");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "../..");

function loadConfig(env, expr) {
    const childEnv = { PATH: process.env.PATH, ...env };
    if (process.env.NODE_PATH) {
        childEnv.NODE_PATH = process.env.NODE_PATH;
    }
    return spawnSync(process.execPath, ["-e", `const c = require("./config/config"); ${expr}`], {
        cwd: ROOT,
        env: childEnv,
        encoding: "utf8"
    });
}

test("production refuses to start without SESSION_SECRET", () => {
    const result = loadConfig({ NODE_ENV: "production", CRYPTO_KEY: "k" }, "");
    assert.notStrictEqual(result.status, 0);
    assert.match(result.stderr, /Missing required secret SESSION_SECRET/);
});

test("production refuses to start without CRYPTO_KEY", () => {
    const result = loadConfig({ NODE_ENV: "production", SESSION_SECRET: "s" }, "");
    assert.notStrictEqual(result.status, 0);
    assert.match(result.stderr, /Missing required secret CRYPTO_KEY/);
});

test("secrets come from the environment", () => {
    const result = loadConfig(
        { NODE_ENV: "production", SESSION_SECRET: "from-env-session", CRYPTO_KEY: "from-env-crypto" },
        "process.stderr.write(JSON.stringify([c.cookieSecret, c.cryptoKey]));"
    );
    assert.strictEqual(result.status, 0, result.stderr);
    assert.deepStrictEqual(JSON.parse(result.stderr), ["from-env-session", "from-env-crypto"]);
});

test("development without secrets gets a random value, not a shared default", () => {
    const expr = "process.stderr.write('SECRET=' + c.cookieSecret);";
    const first = loadConfig({ NODE_ENV: "development" }, expr);
    const second = loadConfig({ NODE_ENV: "development" }, expr);
    assert.strictEqual(first.status, 0, first.stderr);
    const a = first.stderr.match(/SECRET=([0-9a-f]+)/)[1];
    const b = second.stderr.match(/SECRET=([0-9a-f]+)/)[1];
    assert.strictEqual(a.length, 64);
    assert.notStrictEqual(a, b);
});

test("startup config log never prints secret values", () => {
    const result = loadConfig(
        { NODE_ENV: "production", SESSION_SECRET: "do-not-log-me", CRYPTO_KEY: "do-not-log-me-either" },
        ""
    );
    assert.strictEqual(result.status, 0, result.stderr);
    assert.doesNotMatch(result.stdout, /do-not-log-me/);
    assert.match(result.stdout, /\[REDACTED\]/);
});

// Kubernetes mounts Secrets as files (Checkov CKV_K8S_35): each value can be read from the
// file named by <NAME>_FILE instead of the variable itself. Compose and CI keep using env.
test("secrets and the database URI can come from files (*_FILE)", () => {
    const fs = require("node:fs");
    const os = require("node:os");
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nodegoat-secrets-"));
    const write = (name, value) => {
        const file = path.join(dir, name);
        fs.writeFileSync(file, `${value}\n`); // kubectl and editors often add a newline
        return file;
    };
    const result = loadConfig(
        {
            NODE_ENV: "production",
            SESSION_SECRET_FILE: write("SESSION_SECRET", "from-file-session"),
            CRYPTO_KEY_FILE: write("CRYPTO_KEY", "from-file-crypto"),
            MONGODB_URI_FILE: write("MONGODB_URI", "mongodb://from-file:27017/nodegoat")
        },
        "process.stderr.write(JSON.stringify([c.cookieSecret, c.cryptoKey, c.db]));"
    );
    fs.rmSync(dir, { recursive: true, force: true });
    assert.strictEqual(result.status, 0, result.stderr);
    assert.deepStrictEqual(JSON.parse(result.stderr), [
        "from-file-session",
        "from-file-crypto",
        "mongodb://from-file:27017/nodegoat"
    ]);
});

test("a *_FILE that cannot be read stops startup instead of falling back", () => {
    const result = loadConfig(
        { NODE_ENV: "production", SESSION_SECRET_FILE: "/nonexistent/SESSION_SECRET", CRYPTO_KEY: "k" },
        ""
    );
    assert.notStrictEqual(result.status, 0);
    assert.match(result.stderr, /SESSION_SECRET_FILE/);
    assert.doesNotMatch(result.stderr, /WARNING/);
});

// The URI carries the app account's password (threat T4): the startup log must mask it.
test("startup config log never prints the database password", () => {
    const result = loadConfig(
        {
            NODE_ENV: "production",
            SESSION_SECRET: "s",
            CRYPTO_KEY: "k",
            MONGODB_URI: "mongodb://nodegoat_app:db-password-do-not-log@mongo:27017/nodegoat"
        },
        "process.stderr.write(c.db);"
    );
    assert.strictEqual(result.status, 0, result.stderr);
    assert.doesNotMatch(result.stdout, /db-password-do-not-log/);
    assert.match(result.stdout, /nodegoat_app:\[REDACTED\]@mongo:27017/);
    // The app itself still gets the real URI.
    assert.strictEqual(result.stderr, "mongodb://nodegoat_app:db-password-do-not-log@mongo:27017/nodegoat");
});
