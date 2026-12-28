# Agent on Ubuntu 14.04 (prebuilt package)

Ubuntu 14.04 has glibc 2.19, Upstart instead of systemd, and no cgroup v2. The
standard installer refuses it, and it stays that way. For such a host this repository
builds a separate package from the same Agent source, with its own small installer.

Use it only for a host that cannot be moved to a supported system yet. Ubuntu 14.04
itself no longer receives standard security updates; this package does not change that.

**Status: tested in virtual machines only, not on a physical or production host.**
Finish the [acceptance checklist](#acceptance-checklist-for-a-cloned-server) on an
isolated clone first.

## What is in the package

- The official Node.js, Restic and Rclone builds, unmodified, with the same pinned
  versions and SHA-256 values as `installers/install-agent.sh`.
- The compiled Agent.
- A private copy of the C library (Debian 12 packages libc6, libgcc-s1, libstdc++6).
  Only Node.js is started with it. The host's own libraries are not changed, and
  database clients and hooks started by the Agent keep using the host's libraries.

Nothing is downloaded or compiled on the Ubuntu 14.04 host.

## Requirements

- Ubuntu 14.04 x86_64 with Upstart running. Kernel 3.13 and 4.4 were tested.
- AppArmor enabled (the default on Ubuntu).
- 1 GiB free in `/opt` for an installation, and about 1 GiB free in both `/opt` and
  `/var/lib` for each upgrade.
- A user ID for the account `pluton-agent` that nothing else on the host uses, see below.
- Outbound HTTPS to the Pluton server, a correct clock, and a one-time enrollment token.
- Agent 0.9.2 reports the same inventory format as 0.9.0; the server must accept that.

Ubuntu 14.04 usually gives a new system account the ID 999. Many container images use the
same number, for example those of MySQL and PostgreSQL, and the Agent account could then
read and change their files on the host. The installer refuses an ID that a running
process has. On a host with containers, choose a free ID before the installation:

```sh
sudo userdel pluton-agent   # only if a refused installation has just created it
sudo groupadd --system --gid 870 pluton-agent
sudo useradd --system --uid 870 --gid pluton-agent --home-dir /var/lib/pluton-agent \
  --no-create-home --shell /usr/sbin/nologin pluton-agent
```

## Build the package

On a computer with Docker, from a clean, reviewed commit:

```powershell
./scripts/build-ubuntu1404-package.ps1
```

`release/ubuntu-14.04/` then holds the package, `install-agent-ubuntu1404.sh` and
`SHA256SUMS`. The same commit gives the same package bytes as long as the pinned
base image is used. Note the SHA-256 of the package separately from the files: it is
what the installer checks.

## Install

Copy the three files to the host, then:

```sh
sha256sum -c SHA256SUMS
sudo bash install-agent-ubuntu1404.sh --check \
  --package pluton-agent-0.9.2-ubuntu1404-x86_64.tar.gz --sha256 <sha256-of-the-package> \
  --server https://pluton.example.internal --allowed-root /srv/app-01
```

`--check` changes and sends nothing. Run the same command without `--check` to
install. The installer asks for the one-time token without showing it. Repeat
`--allowed-root` for more roots; `--ca-file`, `--storage-ca-file`,
`--allow-insecure-http` and `--token-stdin` work as in the standard installer.

The `pluton-agent` account needs read access to the allowed roots. The installer
stops if it has none and never changes permissions itself.

If the installation stops after it has created files, for example because the token
was refused, it prints what to do: check in the Pluton UI whether the device was
enrolled, run `uninstall --purge`, and start again with a new token.

## Operate

| Task | Command |
| --- | --- |
| Status, integrity and AppArmor state | `sudo bash install-agent-ubuntu1404.sh status` |
| Start, stop | `sudo initctl start pluton-agent`, `sudo initctl stop pluton-agent` |
| Log (created with the first message, rotated by the host) | `sudo tail /var/log/upstart/pluton-agent.log` |

There is no `systemctl` and no `journalctl` here, also where the Pluton UI mentions them.
`status` ends with exit code 0 only when the Agent runs, its files are unchanged and
its AppArmor profile is the expected one.

The Agent starts at boot. If it fails, Upstart starts it again after 10 seconds. An
invalid `/etc/pluton-agent.env` is reported in the log and tried again the same way.

### After a crash

This applies to every platform. While the Agent talks to the server or works, it keeps
`/var/lib/pluton-agent/source-access-activity.json`. A crash, `kill -9` or power loss at
that moment leaves the file behind, and the Agent refuses further work until an operator
has looked. `status` reports `BLOCKED` and the log shows `source-agent-operation-active`.

1. `sudo initctl stop pluton-agent`
2. Make sure no Agent process is left: `pgrep -l -U pluton-agent` prints nothing.
3. Make sure `/var/lib/pluton-agent/jobs` is missing or empty and there is no
   `/opt/pluton-agent/.upgrade-lock`. Otherwise stop here and review them first.
4. Remove only `source-access-activity.json`, then `sudo initctl start pluton-agent`.

## Upgrade and roll back

Pause the plans of this host and wait until nothing is running. Use the installer that
belongs to the new package:

```sh
sudo bash install-agent-ubuntu1404.sh upgrade --check --package <new-package> --sha256 <sha256>
sudo bash install-agent-ubuntu1404.sh upgrade --package <new-package> --sha256 <sha256>
```

The upgrade is the reviewed transaction of [AGENT_UPGRADE.md](AGENT_UPGRADE.md) with
Upstart in place of systemd. It replaces the application, Node.js, Restic, Rclone and the
private library together, keeps identity and configuration, and requires a signed
heartbeat of the new version. If that fails, it restores the previous version by itself.
`Failed stage: PREFLIGHT` means that nothing was changed, most often because the Agent
was working for longer than the 20 seconds the installer waits. Try again when it is idle.

To return to the previous version, use the upgrade ID that was printed, **with the same
package that did the upgrade**:

```sh
sudo bash install-agent-ubuntu1404.sh rollback <upgrade-id> --package <that-package> --sha256 <sha256>
```

This works until the new version has completed its first command, for example a backup.
After that the rollback is refused, because the identity file has changed. Then install the
older package with `upgrade`, after checking in [COMPATIBILITY.md](COMPATIBILITY.md) what
the older version lacks.

The same `rollback` command recovers an upgrade or a rollback that was interrupted.
`status` shows its ID; until then the Agent does no work.

Every upgrade keeps copies in `/var/lib/pluton-agent-upgrades/<id>` and, depending on how it
ended, in `/opt/pluton-agent/.previous*-<id>`, `.failed*-<id>` or `.next*-<id>` (about
500 MiB together). When the installed version is accepted, `status` ends with exit code 0
and no rollback is wanted, these paths of that one ID may be removed. A power loss during
an installation or upgrade can also leave `/opt/.pluton-agent-stage.*`; it may be removed
when no installer is running.

## Uninstall

```sh
sudo bash install-agent-ubuntu1404.sh uninstall
sudo bash install-agent-ubuntu1404.sh uninstall --purge
```

The first form keeps the identity and configuration, the second removes them as well.
A new installation needs `--purge` and a new token. Neither revokes the device on the
server; do that in the Pluton UI. Copies of earlier upgrades are never removed.

## Protection compared with systemd

| systemd unit | Ubuntu 14.04 |
| --- | --- |
| Unprivileged account, `UMask=0077` | Same |
| `ProtectSystem=full` | AppArmor: no writes to `/etc`, `/usr`, `/boot`, `/bin`, `/sbin`, `/lib*`; also none to `/root`, `/opt/pluton-agent`, cron tables and package databases |
| `CapabilityBoundingSet=` (empty) | AppArmor grants no capability |
| `NoNewPrivileges`, `RestrictSUIDSGID` | **Partly lost.** A setuid program can still start as user 0, but without any capability and under the same write rules |
| `PrivateTmp` | **Lost.** `/tmp` is shared with the host |
| `LockPersonality` | **Lost** |
| cgroup process tracking | **Lost.** Leftover processes are found by user ID, so nothing else on the host may use the ID of `pluton-agent`. Processes in containers are left alone |
| journald | Upstart log file |

Restoring files to a path in the first AppArmor row is therefore not possible.

`--without-apparmor` removes everything AppArmor provides above and leaves only the
file permissions of the account. Use it only when AppArmor cannot be enabled, and record
that decision.

## Databases

The Agent uses the clients that are installed on the host:

| Client | Result |
| --- | --- |
| MySQL 5.5 (Ubuntu 14.04) | Works on the same host. Verified TLS to a remote server is refused: this client cannot verify the server's identity |
| PostgreSQL 9.3 (Ubuntu 14.04) | Works |
| PostgreSQL 9.4 to 9.6, MySQL 5.6 and MariaDB 5.5 clients | Accepted, not tested with a real server |
| Oracle and others | Not supported. Use a hook that writes an export into an allowed root |

`pg_dump` must not be older than the PostgreSQL server.

## S3 repositories

Restic and Rclone trust the certificate list of the host. On an old host this list may
lack current authorities. If an S3 backup reports a certificate error, pass a current,
root-owned PEM bundle with `--storage-ca-file`; never turn verification off. See
[S3_REPOSITORY.md](S3_REPOSITORY.md).

## Validation

```powershell
./scripts/validate-ubuntu1404.ps1
```

This builds the package from the committed source and runs it in disposable containers.
It takes about half an hour, because the virtual machines are emulated (QEMU, no KVM).
Results of 2026-12-28:

| Check | Result |
| --- | --- |
| Complete Agent suite in containers, Ubuntu 14.04 and Debian 12 | 353 tests each: 353 pass, 0 fail, 0 skipped |
| The same suite in a booted Ubuntu 14.04.6 with kernel 3.13 | 353 pass, 0 fail, 0 skipped. Three time limits in the tests (25, 300 and 400 ms) are longer there, because they are too short for an emulated processor |
| Life cycle in a booted Ubuntu 14.04.6 with kernel 3.13 and with kernel 4.4 | Pass |

The life cycle covers, with a synthetic server and verified TLS:

- refusal of a wrong checksum, missing or unreadable roots, plain HTTP, and an existing
  installation, without leaving anything behind;
- installation, enrollment, signed heartbeats, AppArmor confinement, restart after
  `kill -9`, stop, a damaged configuration, and reboot;
- one backup to an SFTP repository on the same machine with files, a MySQL 5.5 dump and a
  PostgreSQL 9.3 dump, and the restore of all three;
- upgrade, automatic rollback of a version that cannot run, recovery of an upgrade and of a
  rollback that were killed, return to an older package, and refusal of a busy Agent, changed
  files or an edited job file;
- a process with the same user ID in another PID namespace, as in a container, which is left
  alone;
- uninstall with and without `--purge`, installation without AppArmor, and a refused token.

The test copy of Node.js in the suite is patched to start on Ubuntu 14.04 directly,
because tests start helper programs with it. The life cycle uses the package as shipped.

Not proven: a physical host, other kernels, an AppArmor setup changed by the owner, a
real Pluton server, S3 from this host, and restore to this host through the server.

## Acceptance checklist for a cloned server

Work on an isolated clone that reaches only a Pluton server and an empty test
repository, never the systems the original host talks to. Stop at the first failure and
keep the log.

1. Write down `uname -r`, `lsb_release -d`, `initctl version`, `df -h /opt /var/lib` and
   the database engine and version with its client (`mysqldump --version`,
   `pg_dump --version`).
2. Check that no account named `pluton-agent` with other uses exists. If the host runs
   containers, create the account with a free ID first.
3. `sha256sum -c SHA256SUMS`, then `--check` passes.
4. Install with a token of a test device. `status` ends with exit code 0 and shows
   `pluton-agent (enforce)`.
5. The applications of the host still work: their services run, and
   `dpkg --verify libc6` prints nothing.
6. The device is online in the Pluton UI with the expected Agent version.
7. Run a backup of one allowed root and restore it to another host. Compare the files.
8. Run a backup with a database dump. Load the dump into an empty test database.
9. Cancel a running backup in the UI. Afterwards `pgrep -l -U pluton-agent` shows only
   the Agent itself.
10. Reboot. `status` is good again without any action.
11. Upgrade to a second package and roll back. `status` is good after both, and the
    device in the UI is still the same one.
12. Watch load, memory and the log during one full backup of realistic size.
13. `uninstall --purge`, revoke the test device, and check that `/opt/pluton-agent`,
    `/etc/init/pluton-agent.conf` and `/etc/apparmor.d/pluton-agent` are gone.
