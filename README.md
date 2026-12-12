# PackMount

Version 1.5.3

A Docker-based web interface for accessing RAR archive contents on demand with rar2fs, without permanently extracting them. Mount local, SMB or NFS sources and optionally share their contents over SMB or NFS.

![PackMount interface with example data](docs/mockup.png)

## Features

- Local, SMB and NFS source browsing, connection tests, automatic recovery and capacity checks.
- Mount groups, bulk operations, full editing, cloning and RAR archive validation.
- SMB/NFS export management, client restrictions and SMB session information.
- Web administration, themes, configuration backup/restore, filtered logs and diagnostics.
- Authenticated web access, encrypted source credentials and read-only monitoring tokens.

## Install

Linux, Docker Engine, Compose v2, `/dev/fuse` and appropriate CIFS/NFS kernel support. Published images target AMD64. **Privileged container: use a trusted host and network.**

```bash
git clone https://github.com/dosenthegit/PackMount.git
cd PackMount
```

### Host dependencies

The included [host setup helper](scripts/install-dependencies.sh) supports Ubuntu/Debian, Fedora/RHEL-family and Alpine Linux. It installs host dependencies (FUSE, CIFS and NFS tools, plus Docker Engine and Compose v2 where needed), enables Docker and checks kernel modules and RPC/NFS port conflicts. Some distribution derivatives may require manual Docker installation.

```bash
# Check host prerequisites without making changes
sudo bash scripts/install-dependencies.sh --check-only

# Install missing host dependencies and prepare Docker
sudo bash scripts/install-dependencies.sh
```

If the host is already prepared, the installation step can be skipped. For an RPC port conflict, review the diagnostics first. The optional `--disable-host-rpcbind` flag requires interactive confirmation and refuses to disable rpcbind if host NFS usage or configuration is detected. Do not use it if other RPC services depend on rpcbind.

The helper does not configure persistent mount propagation; follow the deployment steps below.

### Deploy

```bash
cp .env.example .env
nano .env
mkdir -p config data mounts
sudo mount --bind "$PWD/data" "$PWD/data"
sudo mount --make-rshared "$PWD/data"
sudo mount --bind "$PWD/mounts" "$PWD/mounts"
sudo mount --make-rshared "$PWD/mounts"
docker compose up -d --build
```

Set unique web and SMB passwords before starting. Make bind propagation persistent before reboot; see [Operations](docs/OPERATIONS.md). For published images, configure `PACKMOUNT_IMAGE` and use `docker compose -f docker-compose.ghcr.yml up -d` after the desired release is published.

Open `http://HOST_IP:8080` and log in.

## Use

| Page | Purpose |
|---|---|
| Overview | Mount health, capacity, shares and recent activity |
| Mounts | Add, test, edit, start/stop/restart, group, clone and validate archives |
| Shares | Manage SMB/NFS exports, client access and connection addresses |
| Settings | Defaults, recovery, services, credentials, backups, monitoring and diagnostics |
| Logs | Search, filter, export and clear activity logs |

Click **System Status** in the header to view service status in Settings. The sign-out icon ends the web session.

Under Mounts, choose a source type. Browse local folders, or enter a server name/IP (e.g. `//nas` for SMB or `nas` for NFS) and click Browse. For SMB enter the source account and password first; only shares that pass a directory-listing check are offered. NFS uses the client network identity and filesystem permissions, not SMB credentials. Select a result or enter a known path manually. Choose a direct child of `/mnt/packmount`, enable Automount if required and retain Read-only unless writing is necessary. Test the source and mount it. To share the resulting view, select the mounted folder in Shares and specify client restrictions. SMB: `\\HOST_IP\archive`. NFS: `showmount -e HOST_IP`.

To validate an archive, enter its relative `.rar` path in the original source, not the unpacked view. Manual stops suspend shares and automatic recovery until explicitly started again. Mounted requires the expected filesystems and a recent access probe. Active shares require a fresh server export observation and an accessible mount. Unverified exports are not reported as successful. System Status includes mount, share and service health; amber indicates pending or unknown status. If the API refresh fails, live status becomes Unknown until a successful refresh. Activity uses green for confirmed success, blue for information, amber for warnings and red for errors. These checks do not replace client-side file reads.

## Operations

Keep `.env`, `config/`, `data/` and `mounts/` when upgrading. Back up before changes. The image update script pins the previous container image, verifies its offline configuration archive before starting the update, and attempts rollback if the update fails. Settings saved in the GUI persist and override supported environment defaults; host paths and the trusted local-root boundary remain deployment settings.

```bash
# Source-built upgrade after obtaining the new release
docker compose up -d --build
# Published-image upgrade (after publication)
bash scripts/update.sh
# Diagnostics
docker logs --tail=100 packmount
curl -fsS http://localhost:8080/api/health
```

Use Settings to download or restore configuration backups. Backups contain sensitive credentials and keys; use password protection and secure storage. They do not include archive contents or `.env`. Use a monitoring token for external read-only checks. Disable unused services and port mappings. Verify actual SMB/NFS client access on your Linux host before production use.

[Operations](docs/OPERATIONS.md) · [Configuration](docs/CONFIGURATION.md) · [Changelog](CHANGELOG.md) · [Third-party notices](THIRD_PARTY_NOTICES.md) · [MIT License](LICENSE) · [Docker Hub](https://hub.docker.com/r/d0sn/packmount)
