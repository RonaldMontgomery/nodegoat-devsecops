# Base images: Chainguard node (built on Wolfi). Debian 13 distroless carried 56
# OS CVEs that Debian marks affected / fix_deferred (no fix available), which the
# all-severities gate cannot accept. Chainguard rebuilds continuously for near-zero
# CVEs and signs every image with Cosign; container-security.yml verifies those
# signatures before building. The free tier only publishes :latest and :latest-dev
# of the plain node image (node-lts needs a paid account), which track the newest
# Node.js release (26.15.0 at these digests); CI tests on the same major.
# Pinned by digest so a rebuild cannot silently pick up a different image;
# Dependabot (docker ecosystem) proposes digest updates, which go through the
# same scans, signature check and container test as any other change.

# Stage 1: install production dependencies (the -dev variant has npm and a shell).
FROM cgr.dev/chainguard/node:latest-dev@sha256:b5d7ab5f329765af5b03cd061d8f8c07d01758f9f137742fe8b282fdb39eec2b AS deps

WORKDIR /app

COPY --chown=node:node package*.json ./

# Production dependencies only; no package install scripts run during the build.
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force


# Stage 2: minimal runtime image (no shell, no package manager; entrypoint is node)
FROM cgr.dev/chainguard/node:latest@sha256:18a508808df9edb03fa8e0e44bfb3594114d3cef38843ca6763adc36572afd69 AS runtime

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

# Container health (Checkov CKV_DOCKER_2). The runtime image has no shell or curl, so
# Node itself requests the login page over local HTTPS (the certificate is self-signed
# or private, so it is not verified for this loopback check only).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["node", "-e", "require('https').get({host:'127.0.0.1',port:process.env.PORT||4000,path:'/login',rejectUnauthorized:false},r=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1))"]

CMD ["server.js"]
