# Maintainer Notes

This document summarizes repository maintenance settings managed by the repository owner (`@mt4110`) on GitHub.

## Branch Protection (`main`)

Recommended settings on GitHub (not modified automatically by code):

- Require pull requests before merging with at least 1 approving review.
- Require status checks to pass before merging (`CI` workflow).
- Require signed commits.
- Disallow force-pushes and branch deletions on `main`.

## Security Advisories

- Enable **Private vulnerability reporting** in GitHub Repository Settings -> Code security and analysis.

## Release Process

1. Verify all local checks pass (`./scripts/ci-local.sh`) and update `CHANGELOG.md` with the release date.
2. Obtain explicit owner approval before tagging or pushing.
3. Run `.github/workflows/release.yml` (manual `workflow_dispatch` or approved version tag `vX.Y.Z`) to build release binaries, generate `SHA256SUMS`, and attach GitHub build provenance attestations (`actions/attest`).
