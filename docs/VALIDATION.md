# Version 1.5.3 validation

## Completed

- Python unittest discovery: **34/34 passed** (including 21 existing tests, 6 new backend regression tests and 7 update-script tests; 130.987 seconds in the authoring environment).
- Backend regressions cover missing source filesystems, stale mount health, shared eligibility for exports/preview/monitoring, export observation expiration, restricted SMB share visibility, activation log severity, NFS service observation, withdrawal/restoration of stale/healthy exports and the local image version.
- The update tests execute the actual `scripts/update.sh` against disposable config directories and simulated Docker commands. They cover failed pull, failed stop, failed backup, failed startup, failed healthcheck, refusal to replace config when the failed service cannot be stopped, rollback startup failure and successful upgrade. No live Docker operations were performed.
- JavaScript regression suite (`node --test tests/test_frontend.js`): **3/3 passed**. It checks aggregate status, severity-based activity colors and the invalidation/recovery of cached live status after an API failure. Python compilation, JavaScript syntax, shell syntax and YAML parsing passed.
- Chromium rendered the actual HTML/CSS/JavaScript with example API data supplied in memory. Navigation from System Status to Settings, service badges, mount/share colors, API loss and subsequent refresh recovery passed. The README image is from this rendering, not from a live installation. Local HTTP navigation was blocked by the authoring environment's browser policy, so this is not an end-to-end HTTP test.
- GitHub Actions Verify runs the Python and JavaScript tests and retains the Compose validation, Docker build and binary smoke test gates before publication.

## Required Linux integration checks

Docker is unavailable in the authoring environment. Image compilation, dependency compatibility inside the pinned container environment, real FUSE/CIFS/NFS mounts, actual export/client reads, protocol negotiation, network loss/recovery, service restarts and rollback under kernel failures are not verified. Local tests use installed Python dependencies, not the container runtime.

Before production deployment, build on a supported Linux host. Test local, SMB and NFS mounting, multi-part RAR reads and validation, stop/start/restart, network outage and retry limit, manual stop persistence, actual SMB/NFS client access and session warning, settings persistence after reboot, password/token changes, backup/restore, failed edit rollback and graceful shutdown. Verify no orphan mounts or exports remain.

Test real SMB browsing with allowed and denied shares, invalid credentials and required dialects; test NFSv3 restrictions and NFSv4 pseudo-root discovery on the deployment network. Check that unavailable or stale sources do not remain advertised as Active. Test actual export withdrawal, recovery and client reconnection, including active handles. Verify that API failure shows Unknown, not a cached green state. Exercise the update script on a disposable deployment with intentionally failed backup and failed startup before using it in production.

Health probes are bounded directory access checks, not proof every archive file is readable. Export observations are sampled server-side observations, not end-to-end client reads or proof of client disconnection. Kernel tasks in uninterruptible sleep may survive a timeout. Bulk operations remain sequential. GUI backup is configuration-only; retain `.env` and a full offline config backup as well. No license is assigned pending the copyright owner's decision and bundled-component licensing review.
