# Production Deployment Templates

Note: [Dockerfile](../Dockerfile) and [docker-compose.yml](../docker-compose.yml) remain in the repository root so standard `docker build .` and `docker compose up -d` commands work out of the box.

This directory provides supplemental infrastructure templates:

- [k8s/agentguard.yaml](k8s/agentguard.yaml) — Hardened Kubernetes `Deployment` + `Service` (`readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `/livez` & `/readyz` probes, `terminationGracePeriodSeconds: 25`) wired to PostgreSQL 16 (`STORAGE_BACKEND=postgres`) so multiple replicas share state safely.
- [Caddyfile](Caddyfile) — TLS reverse proxy configuration forwarding `X-Forwarded-*` with `TRUST_PROXY=1`.
