# Base images: Chainguard node (built on Wolfi). Debian 13 distroless carried 56
# OS CVEs that Debian marks affected / fix_deferred (no fix available), which the
# all-severities gate cannot accept. Chainguard rebuilds continuously for near-zero
# CVEs and signs every image with Cosign; container-security.yml verifies those
# signatures before building. The free tier only publishes :latest and :latest-dev
# of the plain node image (node-lts needs a paid account), which track the newest
# Node.js release (26.13.1 at these digests); CI tests on the same major.
# Pinned by digest so a rebuild cannot silently pick up a different image;
# Dependabot (docker ecosystem) proposes digest updates, which go through the
# same scans, signature check and container test as any other change.

# Stage 1: install production dependencies (the -dev variant has npm and a shell).
FROM cgr.dev/chainguard/node:latest-dev@sha256:c29ceec5977bc1a11e164ce1799c7295d77055591b136c77ae22eacb840d8825 AS deps

WORKDIR /app

COPY --chown=node:node package*.json ./

# Production dependencies only; no package install scripts run during the build.
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force


# Stage 2: minimal runtime image (no shell, no package manager; entrypoint is node)
FROM cgr.dev/chainguard/node:latest@sha256:7433beeb774f19e8b435f7028d2ceac9866b66b1b19ca90c433f39c44a7f531f AS runtime

WORKDIR /app

COPY --from=deps /app/node_modules ./node_modules
COPY package.json server.js ./
COPY app ./app
COPY config ./config
COPY artifacts/db-reset.js ./artifacts/

# Production mode: the app refuses to start without SESSION_SECRET and CRYPTO_KEY.
ENV NODE_ENV=production

USER 65532

EXPOSE 4000

CMD ["server.js"]
