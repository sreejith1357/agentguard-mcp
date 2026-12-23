# Deployment Configurations

- [docker-compose.yml](docker-compose.yml) — Hardened Docker Compose stack (`read_only`, non-root `1000:1000`, `cap_drop: ALL`, Node healthcheck, optional `postgres` profile). Run from repo root:
  ```bash
  npm run init:env
  docker compose --env-file .env -f deploy/docker-compose.yml up -d --build
  ```
- [k8s/agentguard.yaml](k8s/agentguard.yaml) — Hardened Kubernetes `Deployment` + `Service` (`readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `/livez` & `/readyz` probes, `terminationGracePeriodSeconds: 25`) wired to PostgreSQL 16 (`STORAGE_BACKEND=postgres`).
- [Caddyfile](Caddyfile) — TLS reverse proxy configuration forwarding `X-Forwarded-*` with `TRUST_PROXY=1`.
- [railway.json](railway.json) — Railway deployment manifest (`DOCKERFILE` builder targeting root `Dockerfile`).

*(Note: [Dockerfile](../Dockerfile) and [smithery.yaml](../smithery.yaml) stay in the repository root so `docker build .`, Railway `DOCKERFILE` builds, `npm pack`, and Smithery.ai root discovery work out of the box.)*
