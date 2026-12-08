# Changelog

## 1.5.3 - Stability and accuracy

- Use one observed mount state for the UI, export eligibility, preview, archive validation and monitoring. Withdraw exports when the mount becomes inaccessible or its access probe expires, and restore eligible exports after fresh health returns.
- Invalidate stale server export observations and verify export status after share activation, edits and restart. Log confirmed activation as success, unverified status as a warning, and failed exports as errors.
- Include pending mount and share states in System Status. Failed or timed-out API refreshes mark cached live status unknown and disable stale-state actions until a successful refresh.
- Match the local Compose image tag to VERSION (1.5.3). Pin the actual previous container image before updating, validate the backup, recover after failed stop or backup, and restore config after a failed start or health check. Retain the failed configuration for diagnosis.
- Add backend, frontend and simulated Docker update regression tests to Verify; refresh documentation and the example-data screenshot.

## 1.5.2 - Source discovery and status accuracy

- Browse SMB disk shares using entered credentials and verify directory access before offering a source.
- Browse NFS exports using read-only probes in private mount namespaces, with NFSv4 pseudo-root fallback when exports are not advertised.
- Correct mount status for missing filesystems, stale health checks and incomplete stops.
- Color activity by severity and confirmed success; log successful mounting only after the access probe passes.
- Version static asset URLs to prevent stale browser UI after upgrades.

## 1.5.1 - Interface cleanup

- Single clickable System Status indicator in the header, linked to Settings and colored by observed health.
- Sign-out icon with accessible label; no decorative window controls or duplicate sidebar status.
- Refresh the README screenshot and document status navigation.

## 1.5.0 - Administration and mount reliability

- Separate Overview, Mounts, Shares, Settings and Logs pages; light, dark and system themes.
- Persistent administration settings, web password changes, SMB credentials, service controls and webhook testing.
- Full mount editing, restart, cloning, groups, bulk actions, startup delay, timeout, retry limits and validated options.
- Bounded filesystem access probes, capacity, uptime and recovery states; preserve manual stops.
- Observed SMB/NFS export status, SMB sessions/open files, protocol controls and client restrictions.
- Searchable logs, CSV export and confirmed clearing; read-only monitoring token.
- Configuration snapshots, password-protected GUI backup/restore, rollback, diagnostics, RAR checks and manual update check.
- Automatic database migration, graceful shutdown, refreshed documentation and interface screenshot.
- Linux integration testing with actual FUSE/SMB/NFS remains required before production deployment.

## 1.4.0 - Stability and mount management

- Mount lifecycle checks, share suspension, recovery retry and persistent NFS IDs.
- Read-only defaults, login throttling, path restrictions and bounded logs.
- Edit mount/share settings, test source, top-level preview and connection addresses.
- Service diagnostics, authenticated monitoring endpoint, backup/restore scripts and update rollback.
- Verify gate, multi-stage build and concise documentation.
- Production FUSE/SMB/NFS integration testing remains required.

## Automated weekly Docker rebuild (2026-10-27)

- Schedule GitHub Actions publication for Sundays at 03:00 UTC.
- Always pull updated base images; scheduled builds bypass Docker layer cache to rerun dependency installation.
- Document rebuild limits, registry publication, and controlled server updates.

## Documentation and installer help refresh (2026-10-24)

- Document `scripts/install-dependencies.sh` in README, including check-only, installation and opt-in rpcbind actions.
- Fix the installer `--help` usage path and allow `--help` without root; no change to installation behavior.

### Interface cleanup (2026-10-23)
- Removed inactive Sources, Mounts and Shares links from the sidebar.
- Kept source, mount and sharing panels on the Overview dashboard.
- Simplified sidebar navigation handling.

## Docker Hub + GHCR publication and installation fixes (2026-10-22)

- Publish both `dosenthegit/packmount` and `ghcr.io/dosenthegit/packmount` from one GitHub Actions build.
- Require `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` GitHub repository secrets.
- Fix Samba environment variable mismatch: `PACKMOUNT_SMB_USER` / `PACKMOUNT_SMB_PASSWORD` now work as documented; old `PACKMOUNT_SAMBA_*` variables still work as fallbacks.
- Replace placeholder clone URL with the PackMount repository URL and document reliable bind-mount propagation and binary-image deployment.
- Note that runtime SMB, NFS and FUSE integration still requires validation on a real Linux Docker host.


## 1.3.0 - 2026-10-22

- Added previously missing `.env.example`, `.gitignore` and `.dockerignore`.
- Added Docker healthcheck, bounded container JSON logs and simplified bridge override.
- Reject insecure default web and Samba passwords on startup.
- Hardened encrypted secret key handling: do not silently overwrite an invalid Fernet key.
- Limit writable mount destinations to immediate children of the mount root and shares to registered mounts.
- Validate remote source paths and share client strings, reducing configuration injection risk.
- Prevent plaintext SMB credentials from remaining in runtime credential files after a successful or failed mount command.
- Switch default remote NFS mount behavior from `soft` to `hard` and export roots from `no_root_squash` to `root_squash`.
- Avoid forcing Samba share access as root, use the configured Samba account.
- Added basic same-origin checks for authenticated state-changing requests and a health endpoint.
- Added new installation, upgrade, rollback and troubleshooting documentation.

### Potentially breaking security changes

- Previously insecure/default passwords must now be replaced.
- SMB and NFS access permissions can change and should be retested.
- Mount destination paths must be direct children of `/mnt/packmount`; existing nested records are not modified, but the UI will reject newly created nested paths.

### Verification

Python syntax and shell syntax validated. Docker image build and kernel mount integration require a real Linux Docker host.

### GitHub publishing setup (2026-10-22)
- Added an Actions workflow to publish amd64 container images to GitHub Container Registry on pushes and manual dispatch.
- Added `latest`, git-SHA and semantic-version container tags.
- Added `docker-compose.ghcr.yml` and documented how to pull/run without a local build.
## Packaging refresh
- Updated docs/mockup.png to match the simplified sidebar (Overview, Settings, Logs only).

## Documentation and deployment maintenance
- Corrected Docker Hub image references to `d0sn/packmount`.
- Added `scripts/update.sh` for manual pull, config backup, restart and API health verification for image-based installations.
- Consolidated README upgrade guidance and clarified upgrade limitations.
