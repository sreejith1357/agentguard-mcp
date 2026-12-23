# AgentGuard MCP v4.0.0 Multi-stage Production Dockerfile
FROM node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS builder

WORKDIR /app

# Install build tools for native C++ addon compilation (better-sqlite3)
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ && rm -rf /var/lib/apt/lists/*

# Copy package manifests and install dependencies
COPY package*.json ./
RUN npm ci

# Copy source code, packaging check script, and build TypeScript
COPY tsconfig.json ./
COPY src/ ./src/
COPY scripts/ ./scripts/
RUN npm run build

# Prune devDependencies to keep runtime image lightweight
RUN npm prune --omit=dev

# Production runtime stage
FROM node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS runner

WORKDIR /app
ENV NODE_ENV=production
ENV PORT=3000

# Install CA certificates only; HEALTHCHECK uses built-in Node fetch
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*

# Copy package manifests
COPY package*.json ./

# Copy compiled production node_modules and built artifacts from builder stage
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY public/ ./public/

# Create directory volume mount point for persistent SQLite database & drop root privileges
# Accepts AGENTGUARD_DB_PATH (preferred) or legacy DB_PATH; default via DB_PATH so either override works cleanly
RUN mkdir -p /app/data && chown -R node:node /app
ENV DB_PATH=/app/data/agentguard.db
VOLUME ["/app/data"]

USER node
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:' + (process.env.PORT || 3000) + '/health').then((r) => { if (!r.ok) process.exit(1); }).catch(() => process.exit(1))"]

CMD ["node", "dist/index.js"]
