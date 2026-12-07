# Configuration

Copy `.env.example` to `.env`. Never commit credentials.

| Variable | Default / purpose |
|---|---|
| PACKMOUNT_USER / PACKMOUNT_PASSWORD | Web credentials; unique password required |
| PACKMOUNT_SMB_USER / PACKMOUNT_SMB_PASSWORD | SMB service credentials |
| PACKMOUNT_SMB_WORKGROUP | WORKGROUP |
| PACKMOUNT_ENABLE_SAMBA / PACKMOUNT_ENABLE_NFSD | true; disable unused servers |
| PACKMOUNT_ALLOWED_LOCAL_ROOTS | /data; comma-separated trusted roots |
| PACKMOUNT_MOUNT_ROOT | /mnt/packmount |
| PACKMOUNT_CONFIG_DIR | /config |
| PACKMOUNT_REMOTE_ROOT | /run/packmount/sources |
| PACKMOUNT_CREDENTIAL_ROOT | /run/packmount/credentials |
| PACKMOUNT_SMB_CONF | /etc/samba/smb.conf |
| PACKMOUNT_NFS_EXPORTS | /etc/exports.d/packmount.exports |
| PACKMOUNT_SESSION_MAX_AGE | 86400 seconds |
| PACKMOUNT_SESSION_SECRET | Optional externally managed secret |
| PACKMOUNT_SECURE_COOKIE | false; set true behind HTTPS |
| PACKMOUNT_COMMAND_TIMEOUT | 45 seconds; individual mount commands may have longer limits |
| PACKMOUNT_RETRY_SECONDS | 60; retry missing automounts, minimum 15 |
| PACKMOUNT_LOG_LIMIT | 10000 entries; minimum 100 |
| PACKMOUNT_NFSD_THREADS | 8 |
| PACKMOUNT_MOUNTD_PORT | 20048; align published ports |
| PACKMOUNT_IMAGE | Published image reference |
| PACKMOUNT_UPDATE_HEALTH_ATTEMPTS | 180 update health attempts, shell environment |
| PACKMOUNT_BACKUP_DIR | ../packmount-backups, shell environment |
| PACKMOUNT_COMPOSE_FILE | docker-compose.ghcr.yml, backup script environment |

## Runtime settings

Settings saved in the UI override supported environment defaults. The web username, session signing key, secure-cookie flag, host paths and trusted local-root envelope remain deployment settings. The UI can narrow, but not expand, `PACKMOUNT_ALLOWED_LOCAL_ROOTS`. A password changed in the UI supersedes the bootstrap password. Preserve `config/` and its keys.

Defaults for new mounts: read-only and automount enabled; startup delay 0 seconds, timeout 60 seconds (or configured command timeout), retry limit 0 (unlimited). Individual mounts can override these. Existing mount values are preserved on migration. Use Settings for retry interval, log retention, SMB minimum protocol and service controls.

Advanced options are allowlisted: CIFS `rsize`, `wsize`, `actimeo`, `cache`; NFS `rsize`, `wsize`, `timeo`, `retrans`, `nconnect`; FUSE `attr_timeout`, `entry_timeout`, `negative_timeout`, `max_read`, `kernel_cache`, `auto_cache`, `direct_io`. Availability depends on installed versions and kernel. Arbitrary command or mount flags are rejected.

## Monitoring

`GET /api/health` is public and checks local service health. `GET /api/monitoring` accepts an authenticated session or a bearer token generated in Settings. The token grants no administration rights. Store it privately; generating another token revokes the previous one.

```bash
curl -fsS -H "Authorization: Bearer $PACKMOUNT_MONITOR_TOKEN" http://HOST_IP:8080/api/monitoring
```

Directory probes sample source access and the rar2fs view; capacity is sampled from the source. Server export status is observed separately. These checks do not prove a remote client can read every file. An uninterruptible kernel operation can outlast the application timeout.

Optional HTTPS webhook notifications are best effort and report observed mount loss/recovery, not source credentials. Configure and test the saved endpoint in Settings. Use a trusted destination.
