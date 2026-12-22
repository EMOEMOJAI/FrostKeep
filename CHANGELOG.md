# Changelog

## Unreleased

- Keep the bucket name and encrypted object path of `restore request` and `restore retrieval-status` off rclone's command line, where other local users could read them, and prove a retrieval selects exactly one object before requesting it. The rclone remote name `frostkeepraw` is now reserved for these commands.

## 0.4.0 — 2026-12-21

- Report unsafe or unopenable lock files as `lock_unverifiable` instead of a held lock in health and status.
- Refuse restore downloads and guest restores under directories another user could rename or replace.
- Require Python 3.11 or later; Python 3.10 has reached end of life.
- Move the default lock to `/run/frostkeep/frostkeep.lock` in a root-only directory, so other local users cannot block backups by planting the lock in `/run/lock`. Configurations that set `lock_file` keep their path.
- A configuration without `lock_file` changes lock path on upgrade or downgrade; do not install or downgrade while a restore, cleanup or verification is in progress.

## 0.3.0 — 2026-09-21

- Add read-only local backup history with guest coverage and recorded full-inventory scope.

## 0.2.2 — 2026-09-21

- Clarify restore command help, execution flags, cleanup risks and option defaults.
- Correct stale pre-release wording.

## 0.2.1 — 2026-09-20

- First stable release.
- Keep full-backup failure and interruption alerts active after successful subset backups.
- Deterministic local crypt filename tests across supported encodings.
- GitHub-hosted Python 3.10–3.14 checks, CodeQL and verified release provenance.

## 0.2.0 — pre-release

- Configurable FrostKeep CLI with legacy command wrappers.
- Isolated staging, encrypted guest archives, checksum manifests and verified completion markers.
- Resume using verified uploads, explicit local cleanup, and stopped guest restores.
- Failure/freshness monitoring with optional private HTTPS webhooks.
- Hardened subprocess handling, mapped-container permissions, resource limits and installer rollback.
- Recoverable finalization after hard stops, including older stranded runs, with regression tests.
- Allowlisted, metadata-free releases and a shorter setup/recovery guide.

Validate a full backup, cloud retrieval and isolated restore on your installation before relying on FrostKeep.
