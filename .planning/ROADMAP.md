# Roadmap: AgentGuard MCP

## Overview

Tracks remaining pre-release maintainer decisions on `chore/cleanup` (Phase 1), host-level CI/CodeRabbit/security-history validation (Phase 2), and post-launch v4.1 ecosystem capabilities (`ROADMAP.md`, Phase 3).

## Phases

- [x] **Phase 0: Hardening & Cleanup Baseline** - Steps 0–5 completed on `chore/cleanup` (`check:consistency`, `mkdtempSync` test isolation, `docs/maintainers/`, weekly external-link probe).
- [ ] **Phase 1: Maintainer Release Sign-Off** - Finalize copyright holder, target version/changelog, and public git history remediation before tagging.
- [ ] **Phase 2: CodeRabbit & Hosted CI Verification** - Generate/validate `.coderabbit.yaml` via CLI, run CodeRabbit local review, and pass CI `test-postgres`, `adversarial-postgres`, Docker/Trivy, and `npm audit`.
- [ ] **Phase 3: Ecosystem Expansion (`v4.1`)** - Optional inline enforcing proxy wrapper, TypeScript client SDK, and Grafana/Prometheus dashboard pack.

## Phase Details

### Phase 1: Maintainer Release Sign-Off
**Goal**: Close remaining pre-release maintainer gates cleanly in `PRD.md` (`TASK-007`, `TASK-008`, `TASK-010`, `TASK-011`).
**Depends on**: Phase 0
**Success Criteria** (what must be TRUE):
  1. `LICENSE`, `NOTICE`, `package.json`, and Python SDK metadata match the confirmed copyright holder and contain zero personal emails.
  2. Version manifests and `CHANGELOG.md` reflect the confirmed release version with clean `npm run check:versions` and `npm run check:consistency`.
  3. `docs/maintainers/RELEASE_READINESS.md` reflects the final clean export (`HEAD`).

Plans:
- [ ] 01-01: Apply copyright holder & contact hygiene (`TASK-007`)
- [ ] 01-02: Reconcile target release version & changelog (`TASK-008`)
- [ ] 01-03: Audit public git history & rerun `RELEASE_READINESS.md` (`TASK-010`, `TASK-011`)

### Phase 2: CodeRabbit & Hosted CI Verification
**Goal**: Verify local CodeRabbit CLI configuration/review and remote CI infrastructure jobs (`TASK-009`, `TASK-011`).
**Depends on**: Phase 1
**Success Criteria** (what must be TRUE):
  1. `.coderabbit.yaml` passes `coderabbit config validate --agent` and local diff review runs clean (`coderabbit review --agent`).
  2. GitHub Actions passes `Consistency`, `test-postgres`, `adversarial-sqlite`, `adversarial-postgres`, `docker-scan`, and `npm audit`.

Plans:
- [ ] 02-01: Initialize `.coderabbit.yaml` and run CLI review on host (`TASK-009`)
- [ ] 02-02: Confirm remote GitHub Actions CI parity (`TASK-011`)

### Phase 3: Ecosystem Expansion (`v4.1`)
**Goal**: Deliver high-leverage post-release integrations tracked in `ROADMAP.md` (`TASK-012`..`TASK-014`).
**Depends on**: Phase 2
**Success Criteria** (what must be TRUE):
  1. Example inline proxy enforces `OPEN` and `loop_detected` verdicts with unit + integration tests.
  2. TypeScript client SDK mirrors Python SDK capabilities cleanly.
  3. Grafana dashboard & alert rules parse and match `/admin/metrics` counters.

Plans:
- [ ] 03-01: Optional inline enforcing proxy wrapper (`TASK-012`)
- [ ] 03-02: Official TypeScript client SDK (`TASK-013`)
- [ ] 03-03: Grafana dashboard & Prometheus alert pack (`TASK-014`)
