# Release verification — canonical runbook lives in seedsigner-os

Do **not** duplicate the release ceremony / verification tooling here. The single source of truth is
the OS repo:

**<https://github.com/3rdIteration/seedsigner-os/tree/main/tools/release-verify>**

- [`SKILL.md`](https://github.com/3rdIteration/seedsigner-os/blob/main/tools/release-verify/SKILL.md)
  — the full end-to-end release ceremony & verification runbook (version bump, tags, submodule pin,
  CI dispatch, local rebuild, SHA-256 hash gate), including the **stock upstream verification**
  section for reproducing official (no-smartcard) upstream release hashes.
- `compare-hashes.py` — compare local/CI build outputs against expected hashes (image dir mode or
  manifest-vs-manifest mode).
- `launch-pi.sh` / `launch-luckfox.sh` — local rebuilds reproducing each CI lineage's provenance.
- `stock-verify.sh` — dispatch stock upstream builds (seedsigner/seedsigner +
  seedsigner/seedsigner-os, smartcard disabled) for all Pi boards via this repo's
  **Build Pi & Lafrite** workflow, collect the resulting SHA-256 hashes, and check them against a
  release's asset digests or an expected-hash file.

Run the scripts from a `seedsigner-os` checkout (the `seedsigner-os/` submodule in this repo can be
initialized for that: `git submodule update --init seedsigner-os`). Quick start:

```sh
# Verify upstream release hashes (OS ref = the release tag's commit SHA):
tools/release-verify/stock-verify.sh <app-ref> <os-ref-sha> --release SeedSigner/seedsigner@<tag>
```

This repo's role in the ceremony: the app release is the production distribution (hash-gated), the
`Build Pi & Lafrite` / `Build Luckfox Pico` workflows here are the production CI lineages, and
`AGENTS.md` ("seedsigner-os submodule (release pin)") governs the submodule pin. See also
`docs/repositories.md`.
