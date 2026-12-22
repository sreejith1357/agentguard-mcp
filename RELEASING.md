# Releasing AgentGuard

This document describes the end-to-end release procedure for `agentguard-mcp-server` (npm) and `agentguard-mcp-sdk` (PyPI).

## Prerequisites

1. **Protected `release` Environment**: GitHub repository Settings → Environments → `release` must require manual reviewer approval before `publish-npm`, `publish-pypi`, or `github-release` execute.
2. **Trusted Publishing (OIDC)**:
   - **npm (`agentguard-mcp-server`)**: Configure an npm Trusted Publisher bound to this GitHub repository, workflow `.github/workflows/release.yml`, and environment `release`. No static `NPM_TOKEN` is used.
   - **PyPI (`agentguard-mcp-sdk`)**: Configure a PyPI Trusted Publisher bound to the same repository, workflow `.github/workflows/release.yml`, and environment `release`.
3. **CI Gate on `main`**: Every release tag must point to a commit that is reachable from `origin/main` and has a green run of `.github/workflows/ci.yml` (verified by `scripts/verify-release-ci.mjs`).

## Pre-Release Checklist

Run all checks locally on a clean `main` branch before tagging:

1. **Update version manifests cleanly**:
   Ensure `package.json`, `package-lock.json`, `mcp.json`, `server.json`, `glama.json`, `smithery.yaml`, and `sdk/python/pyproject.toml` carry the target `X.Y.Z` version, then run:
   ```bash
   npm run check:versions
   ```
2. **Update [`CHANGELOG.md`](CHANGELOG.md)**:
   Move release items from `## [Unreleased]` under a dedicated Keep a Changelog heading `## [X.Y.Z] - YYYY-MM-DD`. Confirm extraction succeeds:
   ```bash
   node scripts/extract-release-notes.mjs --tag vX.Y.Z
   ```
3. **Verify workflow pin integrity & full test suites**:
   ```bash
   npm run verify:action-pins
   npm run lint
   npm run format:check
   npm run build
   npx --no-install tsc --noEmit --noUnusedLocals --noUnusedParameters
   npm test
   PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v
   ```
4. **Confirm CI is green on `main`**:
   Push the version/changelog commit to `main` and wait for `.github/workflows/ci.yml` (Node suite, PostgreSQL suite, Docker Compose persistence check, real MCP client E2E, CodeQL, Trivy, and Gitleaks) to complete with status `success`.

## Creating & Publishing a Release

1. Pull the latest `main` commit and create an annotated tag matching the manifest version:
   ```bash
   git checkout main
   git pull --ff-only
   git tag -a vX.Y.Z -m "Release vX.Y.Z"
   git push origin vX.Y.Z
   ```
2. `.github/workflows/release.yml` runs automatically on tags matching `v*`:
   - **`verify-and-package`**:
     - Confirms the tag commit is on `main` and passed `.github/workflows/ci.yml` via `scripts/verify-release-ci.mjs`.
     - Confirms all manifests match `vX.Y.Z` via `scripts/check-versions.mjs`.
     - Runs lint, strict typecheck, build, packaging allowlist verification (`scripts/check-packaging.mjs`), the full test suite (`>= 150` tests), and real-client tarball E2E (`scripts/real-client-e2e.mjs`).
     - Builds the Python SDK wheel/sdist, runs Python unit tests, generates a CycloneDX production SBOM (`sbom.cdx.json`) using pinned `@cyclonedx/cyclonedx-npm@7.0.1`, generates `SHA256SUMS.txt` covering the `.tgz`, `.whl`, `.tar.gz`, and `sbom.cdx.json` artifacts, and extracts the release section from `CHANGELOG.md` via `scripts/extract-release-notes.mjs`.
   - **`publish-npm`** *(awaits `release` environment approval)*: Publishes the exact tested tarball using npm OIDC Trusted Publishing with `--provenance`.
   - **`publish-pypi`** *(awaits `release` environment approval)*: Publishes the exact tested wheel/sdist using PyPI Trusted Publishing.
   - **`github-release`** *(awaits `publish-npm` and `publish-pypi`)*: Verifies `sha256sum -c SHA256SUMS.txt` and runs `gh release create` to publish a GitHub Release containing the npm tarball, Python wheel/sdist, `sbom.cdx.json`, `SHA256SUMS.txt`, and extracted `CHANGELOG.md` release notes.

## Verifying Published Artifacts & Rollback

- Verify downloaded release assets against the attached checksums:
  ```bash
  sha256sum -c SHA256SUMS.txt
  ```
- **Hotfix / Rollback**: Never delete and re-push an already published git tag or overwrite published npm/PyPI versions. If a regression escapes post-publish, deprecate the affected npm version (`npm deprecate`), yank the PyPI release in PyPI project management, cut a patch release `vX.Y.(Z+1)` from `main`, and document the notice in `CHANGELOG.md`.
