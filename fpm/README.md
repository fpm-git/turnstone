# Floatplane Turnstone ops image

This fork stays synchronized with `turnstonelabs/turnstone:main` and builds a
derivative image at `ghcr.io/fpm-git/turnstone-ops` (`fpm/Dockerfile`), extending
the upstream `ghcr.io/turnstonelabs/turnstone:<version>` image with the ops,
observability and Git CLIs (`tini`, `kubectl`, `helm`, `kustomize`, `yq`, `logcli`,
`promtool`, `gh`), a dev toolchain (`git`, `nodejs`, `npm`, `gcc`/`make`, `pytest`,
`ruff`, ...) and the `prom-query` / `loki-query` wrappers in `bin/`.

## Image tags

Every successful build publishes:

- `ghcr.io/fpm-git/turnstone-ops:<turnstone-version>` - current build for that version
- `ghcr.io/fpm-git/turnstone-ops:<turnstone-version>-<revision>` - the fork `main`
  commit that was built (immutable source tag)
- `ghcr.io/fpm-git/turnstone-ops:latest` - latest build

Deployments pin the digest shown in the job summary. Images are signed with
Cosign (keyless) and include an SPDX SBOM attestation.

## Automation

`.github/workflows/fpm-turnstone-ops.yml`:

Triggers: `push` to `main` touching `fpm/**` or the workflow file (rebuild only),
daily schedule and `workflow_dispatch` (merge upstream `main`, then rebuild;
`workflow_dispatch` can pass a `turnstone_version`).

1. Scheduled / manual runs: merges `turnstonelabs/turnstone:main` into this
   fork's `main` (`git merge --no-edit`; does not touch `fpm/`).
2. Checks out the fork's `main`, reads the Turnstone version from
   `pyproject.toml` (static `version = "..."`), resolves the upstream
   `ghcr.io/turnstonelabs/turnstone:<version>` digest and builds `fpm/Dockerfile`
   on top of it (`linux/amd64`, the only upstream platform).
3. Smoke-tests the image (`turnstone` user, all CLIs, entrypoint) and pushes to
   `ghcr.io/fpm-git/turnstone-ops` (GHCR login uses the built-in `GITHUB_TOKEN`
   with job-level `packages: write`, same as the openbao fork; the sync job
   pushes `main` with the same token).
4. Signs the digest with keyless Cosign and verifies it.

Build-arg defaults in `fpm/Dockerfile` are the verified 2026-12-20 releases
(`KUBECTL_VERSION=v1.36.5`, `HELM_VERSION=v4.3.3`, `KUSTOMIZE_VERSION=v5.8.3`,
`YQ_VERSION=v4.55.1`, `PROMETHEUS_VERSION=3.17.0`, `GH_VERSION=2.108.0`,
`LOGCLI_VERSION=v3.7.11`, `TINI_VERSION=v0.19.0`). Update them with a commit to
`fpm/Dockerfile` (or pass build-args); the push triggers a rebuild.

Note the URL forms: `KUSTOMIZE_VERSION` carries a `v` (tag `kustomize/v5.8.3`,
file `kustomize_v5.8.3_...`); `PROMETHEUS_VERSION` and `GH_VERSION` have NO
leading `v` (the Dockerfile adds it for the release URL).