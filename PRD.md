# PRD.md — AgentGuard MCP Engineering & Release Task Checklist

Task ledger for **Ralph Loop** (`npm run ralph`) and **GSD** phase execution.
Rules: Execute strictly ONE unchecked (`[ ]`) task per fresh session, verify all `AGENTS.md` gates (`npm run lint`, `npm run format:check`, `npm run build`, `npm run check:consistency`, `npm test`), commit the change cleanly, and flip `[ ]` to `[x]`.

---

## Phase 1: Cleanup & Baseline Hardening (`chore/cleanup`)
- [x] **TASK-001**: Implement automated consistency check gate in `scripts/check-consistency.mjs`, add CI `Consistency` job, and fix doc/env/wording/SPDX drift (`03814cc`).
- [x] **TASK-002**: Isolate all `npm test` and test-file SQLite databases using per-run `fs.mkdtempSync` cleanup and remove fixed `/tmp/agentguard-test.db` from `package.json` and CI (`a63a981`).
- [x] **TASK-003**: Skip `tests/adversarial/08-fresh-clone.test.ts` cleanly when `.git` is absent in clean archive exports (`4e6e0df`).
- [x] **TASK-004**: Delete stale `data/` and `benchmarks/benchmark_hotpath.mjs`, harden `.gitignore`/`.dockerignore`, add `node:` prefixes in `src/db/schema.ts`, and remove hardcoded version from `Dockerfile` header (`4482866`).
- [x] **TASK-005**: Move maintainer checklists (`RELEASE_GATES.md`, `RELEASE_READINESS.md`, `ADVERSARIAL_RESULTS.md`) into `docs/maintainers/` and scope `README.md` doc links (`cfbd989`).
- [x] **TASK-006**: Move `--check-external` out of PR CI into weekly warning-only workflow `.github/workflows/external-links.yml` (`7956285`).

## Phase 2: Pre-Release Maintainer Sign-Off (Awaiting Owner Confirmation)
- [ ] **TASK-007**: Confirm and apply exact copyright holder line across `LICENSE`, `NOTICE`, and SPDX file headers; re-verify zero personal emails across tracked files, Python SDK metadata, and git author config.
- [ ] **TASK-008**: Confirm target release version and `CHANGELOG.md` structure (clean `1.0.0` vs `4.0.0` based on whether prior npm/PyPI/Docker artifacts were published), update manifests with `scripts/check-versions.mjs`, and reconcile `README.md`.
- [ ] **TASK-009**: Configure local CodeRabbit CLI on host (`coderabbit config --agent --generate`), validate generated `.coderabbit.yaml` via CLI, and run `coderabbit review --agent` against branch changes.
- [ ] **TASK-010**: Audit public GitHub history on `sreejith1357/agentguard-mcp` for historical `.db`/scratch blobs; rotate any previously exposed test/deploy credentials or rewrite history before tagging.
- [ ] **TASK-011**: Re-generate `docs/maintainers/RELEASE_READINESS.md` against the final release `HEAD` commit (`git archive`, full secret regex scan, double `npm test`, and adversarial suite) and verify remote CI gates (`test-postgres`, `adversarial-postgres`, `docker-scan`, `npm audit`).

## Phase 3: Post-Launch (`ROADMAP.md` v4.1 Backlog)
- [ ] **TASK-012**: Add optional inline intercepting proxy mode (`examples/proxy/` or dedicated wrapper) translating AgentGuard `OPEN`/`loop_detected` verdicts into downstream block responses (`ROADMAP.md`).
- [ ] **TASK-013**: Publish official TypeScript client SDK matching `sdk/python` ergonomics with `verifyWebhookSignature` (`v2`) helper and tests.
- [ ] **TASK-014**: Add Grafana dashboard JSON + Prometheus alert rules referencing `/admin/metrics` counters and rollup latency histograms.
