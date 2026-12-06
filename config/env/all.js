"use strict";

// default app configuration
//
// Secrets are never stored in source control (Lab 2 / threat T4).
// SESSION_SECRET and CRYPTO_KEY are supplied at runtime from the environment (or, in
// Kubernetes, from files named by SESSION_SECRET_FILE and CRYPTO_KEY_FILE):
//   - local: an ignored .env file (see .env.example)
//   - CI: generated per run, never stored
//   - cloud: AWS Secrets Manager, injected by the host at startup (planned)
// In production a missing secret stops startup instead of falling back to a default.
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

// A value comes from the variable itself or, when <NAME>_FILE is set, from that file
// (Kubernetes mounts Secrets as files: Checkov CKV_K8S_35). The file wins; one trailing
// newline is dropped. An unreadable file stops startup rather than falling back.
function fromEnvOrFile(name) {
    const file = process.env[`${name}_FILE`];
    if (!file) {
        return process.env[name];
    }
    try {
        return fs.readFileSync(file, "utf8").replace(/\r?\n$/, "");
    } catch (err) {
        throw new Error(`Cannot read ${name}_FILE (${file}): ${err.code || err.message}`);
    }
}

const port = process.env.PORT || 4000;
let db = fromEnvOrFile("MONGODB_URI") || "mongodb://localhost:27017/nodegoat";

function requiredSecret(name) {
    const value = fromEnvOrFile(name);
    if (value) {
        return value;
    }
    if (process.env.NODE_ENV === "production") {
        throw new Error(`Missing required secret ${name}; refusing to start in production`);
    }
    // Development/test only: a random per-process value, so no shared default exists.
    console.warn(`WARNING: ${name} not set; using a random per-process value (not for production)`);
    return crypto.randomBytes(32).toString("hex");
}

module.exports = {
    port,
    db,
    cookieSecret: requiredSecret("SESSION_SECRET"),
    cryptoKey: requiredSecret("CRYPTO_KEY"),
    cryptoAlgo: "aes256",
    // TLS key and certificate for the HTTPS server (fix for A6). Never stored in the repo:
    //   - local: scripts/dev-cert.sh writes a throwaway self-signed pair to artifacts/cert/
    //   - CI: generated per run by scripts/smoke-test.sh
    //   - Compose: artifacts/cert/ mounted read-only at /run/secrets/tls
    //   - Kubernetes: the nodegoat-tls Secret mounted at /run/secrets/tls
    tlsKeyFile: process.env.TLS_KEY_FILE || path.resolve(__dirname, "../../artifacts/cert/tls.key"),
    tlsCertFile: process.env.TLS_CERT_FILE || path.resolve(__dirname, "../../artifacts/cert/tls.crt"),
    // Idle session lifetime; each response extends it (rolling sessions).
    sessionMaxAgeMs: 30 * 60 * 1000,
    hostName: "localhost",
    environmentalScripts: []
};
