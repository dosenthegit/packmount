# Third-party components and licenses

PackMount's own source code and documentation are licensed under the MIT
License. This license does not replace the license or terms for third-party
software installed by the Docker image or host setup helper. Review each
component's terms before redistributing a modified source bundle or image.

| Component | How it is used | License / terms | Notices and source |
|---|---|---|---|
| rar2fs | Built into the Docker image and used to expose RAR archives through FUSE | GNU GPL v3.0 (GPL-3.0) | [Upstream source](https://github.com/hasse69/rar2fs); the image includes its upstream `COPYING` text under `/usr/share/doc/packmount/licenses/rar2fs-COPYING`. Provide the corresponding source and other GPLv3-required materials when distributing the binary. |
| UnRAR / libunrar | Built into the Docker image and used by rar2fs and archive validation | UnRAR license; not MIT or GPL | [Upstream license text](https://github.com/pmachapman/unrar/blob/master/license.txt); the Docker build copies the license bundled with the pinned source into `/usr/share/doc/packmount/licenses/unrar-license.txt`. The terms permit use to handle RAR archives but prohibit recreating the proprietary RAR compression algorithm. Check the exact terms shipped with the pinned source release. |
| FastAPI | Python web API framework | MIT | https://github.com/fastapi/fastapi |
| Uvicorn | ASGI server | BSD-3-Clause | https://github.com/encode/uvicorn |
| Pydantic | Data validation | MIT | https://github.com/pydantic/pydantic |
| python-multipart | Multipart form parsing | Apache-2.0 | https://github.com/Kludex/python-multipart |
| itsdangerous | Signing and serialization | BSD-3-Clause | https://github.com/pallets/itsdangerous |
| cryptography | Cryptographic primitives | Apache-2.0 OR BSD-3-Clause | https://github.com/pyca/cryptography |
| FUSE | Filesystem interface used by rar2fs | LGPL-2.1 / GPL-2.0 (depending on component) | https://github.com/libfuse/libfuse |
| Samba | Optional SMB server in the image | GNU GPL-3.0 | https://www.samba.org/ |
| Linux NFS utilities / kernel NFS server | NFS client/server support in the image | Component-specific open-source licenses | https://github.com/stefanha/nfs-utils and the Linux kernel source. |
| Docker Engine and Compose | Host deployment tools installed by the optional helper | Product- and component-specific terms | https://docs.docker.com/ |

## Python and base-image dependencies

`backend/requirements.txt` pins Python dependencies, while the Docker base image and its apt packages are selected in `Dockerfile`. Their license texts are supplied by their respective distributions and package metadata. This project-level notice does not replace those package notices. The optional host helper installs packages from the host distribution and Docker’s own repositories; those packages remain under their original terms.

## Important distribution note

The Dockerfile compiles rar2fs against UnRAR/libunrar and packages both.
Those components have distinct licensing terms. The UnRAR license text imposes
restrictions, so do not assume that the combined distribution is compatible
with GPL-licensed rar2fs. This notice is not a legal compatibility determination. Before
publishing or redistributing the resulting image, review the exact upstream
license files for the pinned versions and obtain qualified advice if needed.

The image also contains software supplied by Debian and Python package
maintainers. The table above identifies direct components visible in the
Dockerfile and `backend/requirements.txt`; it is not a complete generated
software bill of materials. For a release, generate and publish an SBOM from
the final image and include all notices/license texts required by each
component.

## UnRAR source notice

The UnRAR source code is freeware for handling RAR archives. Copyrights to RAR and UnRAR are owned by Alexander Roshal. UnRAR source code may not be used to develop a RAR/WinRAR-compatible archiver or to recreate the proprietary RAR compression algorithm. Distribution of modified UnRAR source requires including the full required notice from the upstream license in the license or documentation and in source comments of the resulting package. The UnRAR utility may be distributed inside other software packages. The upstream text is included in the Docker image at `/usr/share/doc/packmount/licenses/unrar-license.txt`.
