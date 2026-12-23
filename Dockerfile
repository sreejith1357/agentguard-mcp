# AgentGuard MCP Multi-stage Production Dockerfile
FROM node:22-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS builder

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
FROM node:22-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS runner

WORKDIR /app
ENV NODE_ENV=production
ENV PORT=3000

# Apply Debian security patches, install CA certificates, and drop runtime npm/corepack to minimize image CVEs
RUN apt-get update \
  && apt-get upgrade -y \
  && apt-get install -y --no-install-recommends ca-certificates \
  && rm -rf /var/lib/apt/lists/* \
  && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack

# Copy package manifests
COPY package*.json ./

# Copy compiled production node_modules and built artifacts from builder stage
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY public/ ./public/

# Create directory volume mount point for persistent SQLite database & drop root privileges
# Accepts AGENTGUARD_DB_PATH (preferred) or legacy DB_PATH; default via DB_PATH so either override works cleanly
RUN mkdir -p /app/data && chown -R node:node /app/data
ENV DB_PATH=/app/data/agentguard.db
VOLUME ["/app/data"]

USER node
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:' + (process.env.PORT || 3000) + '/health').then((r) => { if (!r.ok) process.exit(1); }).catch(() => process.exit(1))"]

CMD ["node", "dist/index.js"]
