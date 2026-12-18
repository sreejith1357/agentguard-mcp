## Summary
Describe what changed and why. Link any related issue or audit finding ID (`AG-xxx`).

## Changes Made
-
-

## Verification Checklist
- [ ] Added or updated regression tests under `tests/`
- [ ] `npm run build` passes cleanly
- [ ] `npm run lint` passes (`tsc --noEmit`)
- [ ] `npx tsc --noEmit --noUnusedLocals --noUnusedParameters` passes
- [ ] `npm test` passes with zero skipped/failing tests
- [ ] If schema changed: added ordered, idempotent, copy-safe migrations for **both** SQLite and PostgreSQL
- [ ] If env vars or behavior changed: updated `docs/CONFIG_REFERENCE.md`, `README.md`, or `docs/THREAT_MODEL.md`
- [ ] Confirmed no secrets, `.db` files, or sensitive fixtures are included
