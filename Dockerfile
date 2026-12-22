# syntax=docker/dockerfile:1

# Base images are pinned by digest as well as tag, so a rebuild gets exactly
# the bytes that were tested; Dependabot proposes digest updates weekly.

# ---------------------------------------------------------------- build ----
# Full dependency tree, used only to compile the front end.
FROM node:25-trixie-slim@sha256:aabbe39553d15ede8a97cc60c9e1a97034ff772afcf696ea42b94e7f5f2ec71b AS build

WORKDIR /app

# --ignore-scripts: no dependency needs an install script, and none gets to
# run one. better-sqlite3 ships prebuilt binaries for each platform and libc
# inside the package; the npm bundled with Node 22 would otherwise compile it
# from source despite them.
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts

COPY . .
RUN npm run build

# ----------------------------------------------------------------- deps ----
# Production dependencies only, installed where npm exists; the runtime image
# has no npm, no shell and no package manager.
FROM node:25-trixie-slim@sha256:aabbe39553d15ede8a97cc60c9e1a97034ff772afcf696ea42b94e7f5f2ec71b AS deps

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force

# better-sqlite3 carries SQLite's C sources (only needed to compile) and
# prebuilt binaries for every OS. This glibc Linux image can load only the
# linux-* ones, so the rest is dead weight: about 20 MB.
RUN cd node_modules/better-sqlite3 \
  && rm -rf deps src \
  && find prebuilds -name '*.node' ! -name 'linux-x64.node' ! -name 'linux-arm64.node' -delete

# The volume's mount point, owned by the runtime user. A named volume takes
# this ownership when it is first created.
RUN mkdir -p /app/data && chown 1000:1000 /app/data && chmod 700 /app/data

# -------------------------------------------------------------- runtime ----
# Distroless: Node and its libraries, nothing else. Same Debian release as the
# stages above, so the native module's libc matches.
FROM gcr.io/distroless/nodejs22-debian13@sha256:18cfb30cddc42315df630272b093422e18cc692168fc5c0d46b201a1735c250b AS runtime

ENV NODE_ENV=production
WORKDIR /app

COPY --from=deps  /app/node_modules ./node_modules
COPY --from=deps  /app/package.json ./package.json
COPY --from=build /app/public/dist  ./public/dist
COPY --from=build /app/views        ./views
COPY --from=build /app/src          ./src
COPY --from=build /app/server.js    ./server.js
COPY --from=deps  --chown=1000:1000 /app/data ./data

# SQLite writes here. Without a mounted volume the database, and with it every
# unread secret, disappears when the container is replaced.
VOLUME ["/app/data"]

# uid 1000 rather than distroless's own 65532: volumes created by earlier
# images, which ran as the `node` user, belong to 1000 and stay writable.
USER 1000:1000
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/nodejs/bin/node", "-e", "fetch('http://127.0.0.1:3000/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]

# The image's entrypoint is node itself, running as PID 1, so SIGTERM reaches
# the graceful shutdown handler directly.
CMD ["server.js"]
