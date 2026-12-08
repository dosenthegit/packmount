# Operations, upgrade and recovery

## Before upgrading

Stop mounts and SMB/NFS clients gracefully; schedule a maintenance window. Keep a copy of the previous application checkout/image.

```bash
docker compose down
mkdir -p ../packmount-backups
tar -czf "../packmount-backups/config-$(date +%Y%m%d-%H%M%S).tar.gz" -C . config
# Ensure backup includes config/fernet.key, config/session.secret, database and any WAL files.
```

**Never delete or regenerate `config/fernet.key`** when upgrading: encrypted passwords depend on it. Protect backups since they contain authentication data.

## Deploy

Replace repository source files but keep `config/`, `data/`, `mounts/` and existing `.env` unchanged. Compare `.env` with the new `.env.example` and set strong passwords. Review changed Samba user mapping and NFS root-squash permissions.

```bash
mkdir -p config data mounts
docker compose config
docker compose up -d --build
docker compose ps
docker compose logs --tail=100 packmount
curl -fsS http://127.0.0.1:8080/api/health
```

`docker compose restart` alone **does not** rebuild the image. `up -d --build` does. After deployment verify: login, local sources, remote SMB/NFS sources, the rar2fs view, SMB client access and any NFS clients.

## Host bind mount propagation

The Docker bind mounts request `rshared` propagation so FUSE mounts can be visible to the host. Host paths must support shared propagation. Example (run from project directory on Linux):

```bash
sudo mount --bind mounts mounts
sudo mount --make-rshared mounts
sudo mount --bind data data
sudo mount --make-rshared data
findmnt -o TARGET,PROPAGATION | grep -E 'mounts|data'
```

This is a one-time setup only until reboot: make it persistent using properly reviewed systemd mount units or host fstab entries. Never blindly change mount propagation on production storage without reviewing the mount tree.

## Diagnostics

```bash
ls -l /dev/fuse
docker compose ps
docker compose exec packmount command -v rar2fs
docker compose exec packmount mountpoint /mnt/packmount/YOUR_MOUNT
docker compose exec packmount testparm -s
docker compose exec packmount exportfs -v
ss -lntup | grep -E ':(8080|445|139|111|2049|20048)\b'
```

If port 445 or 2049 is busy, remove unneeded mappings or stop conflicting host services; avoid publishing the API or fileshares publicly. SMB access may change because `force user` is now the configured Samba account rather than root; change ownership/ACLs on the underlying mounted data only if appropriate. NFS defaults to `root_squash`, which may require correct UID/GID permissions. Re-exported FUSE views can be sensitive to permissions and kernel behavior.

## Rollback

```bash
docker compose down
# Restore your previous source checkout, Compose files and .env.
# Restore config backup only if the upgrade modified data and you need full rollback.
tar -xzf ../packmount-backups/config-YOUR-TIMESTAMP.tar.gz -C .
docker compose up -d --build
```

Do not extract a backup over a running SQLite database. Restoring an older DB discards any state changes made after backup.

## Deploy and update from Docker Hub or GHCR

Use `docker-compose.ghcr.yml` with `PACKMOUNT_IMAGE=d0sn/packmount:latest` (or `ghcr.io/dosenthegit/packmount:latest`) in `.env`. Preserve the entire `/config` host bind directory, particularly `fernet.key`. Backup first as described above; then:

```bash
docker compose -f docker-compose.ghcr.yml pull
docker compose -f docker-compose.ghcr.yml up -d --no-build
docker compose -f docker-compose.ghcr.yml ps
```

The `rshared` host mount setup must be in place before startup and persist after reboot. Do not use `docker compose up -d --build` with the published-image file. Check SMB and NFS access after upgrading.

## Easier image-based updates

After the initial published-image installation, run `bash scripts/update.sh` from the repository directory in a maintenance window. It pulls the configured `PACKMOUNT_IMAGE`, stops the service, backs up `config/` and starts the new image, then checks the internal API healthcheck. The script does not update itself: use `git pull --ff-only` to fetch updated scripts/docs, after reviewing changes. It pins the exact image of the existing container before pulling, prepares a private backup target before stopping, and checks the compressed archive before starting the new image. A failed stop or backup triggers a restart of the prior image without replacing config. A failed startup or health check attempts to stop the failed container, extract the backup to staging, preserve the failed config directory, restore the previous config, and start the pinned prior image. It never replaces config if stopping the failed container fails. The script returns a nonzero exit code for a failed update even when rollback succeeds. The previous image is retained under the reported rollback tag; for digest-based deployment set PACKMOUNT_IMAGE to that tag after rollback. Verify the rollback and client access manually; the service check does not guarantee remote filesystem access. Do not run concurrent updates or other Compose operations during the maintenance window.

**Manual rollback:** stop the service, restore a known previous immutable image tag (or digest) in `.env`, then start it again. Restore the `config/` backup only if required and only while the container is down. Verify mount propagation and clients after every upgrade.

**Unattended upgrades:** not recommended by default for a privileged filesystem service. If necessary, schedule `scripts/update.sh` during a known maintenance window with systemd, with monitoring and a tested rollback plan, rather than updating at an arbitrary time.

## Version 1.4 migration

Existing databases are migrated in place. NFS shares receive persistent fsids; clients may need to remount after the first upgrade. New mounts/shares default to read-only; existing permissions are preserved. The default local root is now `/data`. Configure extra trusted roots explicitly if needed. Stop disables recovery for the mount until Start is selected.

Use `bash scripts/backup.sh backup` or `bash scripts/backup.sh restore ARCHIVE` for offline configuration backup and restore. For a source deployment set `PACKMOUNT_COMPOSE_FILE=docker-compose.yml` in the shell. Backups contain secrets; keep them private.

Before production use test local and remote FUSE mounts, CIFS read-only, NFS exports, service-disable settings, connection loss/recovery, busy unmount, host reboot and rollback on a spare host.

## Version 1.5 administration

Upgrade in a maintenance window and retain the original `.env`, configuration directory and bind paths. The database is migrated in place. Back up the entire stopped configuration directory before upgrading; an older application may not understand the migrated database.

The GUI backup is a logical configuration snapshot, separate from the CLI full configuration archive. It includes mount/share records, saved settings and the credential key, but not logs, archive data, host environment or bootstrap secrets. Password-protected backups use authenticated encryption. Keep unencrypted snapshots private. The application retains five private automatic snapshots under `config/backups/`. Restoring interrupts mounts and invalidates web sessions; use a trusted backup and verify settings, credentials and client access afterwards. A restored active configuration can require time to remount. If rollback cannot restore services, retain the previous backup and inspect diagnostics.

Use Mounts to start, stop, restart, edit or clone configurations; group operations report individual results. An active edit may disconnect clients. A failed operation does not guarantee a kernel-stuck filesystem can be unmounted. Do not remove mount directories or force unmounts without checking host mount propagation. Stop the container gracefully and inspect the host mount table before maintenance. RAR validation tests the source archive with UnRAR and may take time or fail for password-protected archives.

Settings offers diagnostics and an explicit update check against public GitHub tags; it does not install updates. Some server checks depend on host kernel features and permissions. Confirm real client reads, NFS re-export, SMB session reporting and recovery after a network interruption before deployment.

## Remote source browsing

Enter a hostname or IPv4 address in Mounts > Add source and select SMB or NFS. SMB uses the entered credentials for `smbclient` enumeration and directory listing, with a temporary mode-0600 authentication file removed after discovery. Re-enter the password when browsing an existing SMB source; stored passwords are not silently reused for discovery. SMB checks use the selected SMB dialect; a subsequent kernel CIFS mount can still fail. NFS has no username/password login in this implementation: the Linux client identity and server export/Unix permissions determine access. `showmount -e` lists advertised exports; where unavailable, the NFSv4 pseudo-root and its immediate directories are probed. NFS tests use read-only temporary mounts inside a private mount namespace (`unshare`) with bounded timeouts. The returned list is not exhaustive: hidden/unadvertised exports, unsupported paths and timeouts may require manual path entry. Discovery checks at most 100 candidates for up to 45 seconds. Hostnames/IPv4 addresses are supported; IPv6 discovery is not implemented. A readable result is not proof of write permission or every archive file being readable.

Mount badges: green Mounted means observed rar2fs, expected remote filesystem (where applicable) and recent successful access probe. Gray Stopped/Disabled is intentional inactivity. Amber covers transitions and pending/stale checks; red covers errors, unreachable mounts and exhausted retries. Recent activity uses severity and confirmed success. Refresh the browser after updating; versioned assets prevent older cached scripts being reused.

## Version 1.5.3 status and update behavior

A mount is eligible for export or file preview only when the expected rar2fs and (for SMB/NFS sources) network filesystems are observed and a successful directory access probe is current. The physical `mounted` flag in the monitoring API is not an accessibility guarantee; use `status == Mounted`. Stale or failed health removes export eligibility. The recovery loop reconciles the actual generated export set with this eligibility and retries failed configuration reloads. Existing client handles and hung kernel I/O may require manual intervention.

An Active share requires a recent server-side enumeration: SMB share name from the running Samba server, or NFS export path from a running NFS server. A restricted SMB share that cannot be observed locally is Unknown rather than falsely successful. Suspended means the share is not eligible for export; it is not proof that all existing client sessions have closed. If an inaccessible or disabled share is still observed as advertised, the status is Error. Failed or unverified activations are logged as ERROR or WARN, respectively. A successful configuration reload may still need a client-side read test.

System Status is red for known errors, amber for pending/unknown states and green only when all current checks are satisfactory. Intentional stopped mounts and disabled services do not alone cause an error. When a status API refresh fails or exceeds 20 seconds, the UI marks live mount/share/service status Unknown, replaces counts with dashes, and reports the last successful refresh time. Historical activity entries remain historical.
