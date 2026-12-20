# Heimdall: The Nord System Maintenance Service

See [Current project state](docs/PROJECT-STATE.md) for the capabilities, supported builds, and limits of this repository.

Heimdall maintains the integrity, compatibility and continuity
of NordOS.

It coordinates system updates, maintenance, deployment and recovery
according to the Nord Platform Contract.

## Implementation priority

Heimdall is the first implementation priority of the new Nord
distribution infrastructure.

The initial objective is to update an existing NordOS installation
without requiring reinstallation from an ISO.

## Development milestones

- [x] System inventory and update planning.
- [x] Versioned development release manifests.
- [x] Local signed release and artifact verification.
- [x] Maintenance package staging in an isolated directory.
- [ ] Production update discovery and trusted release delivery.
- [ ] System activation and recovery.
- [ ] Nord Settings integration.
- [ ] Shared deployment infrastructure with Nord Installer.

## Current prototype

The inventory and planning commands read system metadata and treat
candidate update manifests as untrusted planning inputs. Existing
Debian package metadata remains a transitional inventory source.

### Native application requests

A desktop account with request access can queue a package from the
protected Thor inbox.

    heimdall request-installation editor.npkg --publisher nord-software

The isolated NordOS launcher starts a reviewer with the desktop UID
and an inherited compositor channel. Heimdall claims only requests
for that UID, then releases the queue lock before Thor opens a prompt.
The request by itself confers no installation authority.

After Thor confirms publication, Heimdall invokes the User API as the
desktop account, with no supplementary groups or authorization channel.
A published request with `userProvisioned` set to false can be retried
from that account with `heimdall provision-application APPLICATION_ID`.
Use the verified application ID returned by Thor. The retry leaves the
system package and publication in place.

### Installed application lifecycle

In the NordOS development VM, Heimdall lists installed applications,
coordinates authorized installation and publication through Thor,
and manages user registration through the User API. It also provides
protected removal and separate user unprovisioning. See the
[Nord Write lifecycle](https://github.com/serjykalstryke/NordOS/blob/main/implementations/nordos-independent/tests/write-lifecycle.md) and
[Nord Software lifecycle](https://github.com/serjykalstryke/NordOS/blob/main/implementations/nordos-independent/tests/software-lifecycle.md) tests.

These application workflows do not enable production system updates.
The release commands verify and stage local inputs; activation and
rollback for OS updates remain experimental.

## Development

    ./heimdall status
    ./heimdall plan example-composition.json
    python3 -m unittest discover -s tests -v

## Architecture

See the [Heimdall architecture specification](https://github.com/serjykalstryke/NordOS/blob/main/docs/architecture/HEIMDALL.md).

The implementation must preserve User Space, native runtime
independence and compatibility subsystem boundaries.

Implementation technologies remain subject to evaluation.

## Authenticated release verification

Heimdall supports local signed release manifests and artifact
verification. See [the development manifest specification]
(docs/RELEASE-MANIFEST.md).

Production release discovery and trust management remain
under development. No command authorizes or performs a
system update yet.

## Transaction staging

Heimdall can stage signed maintenance packages without
installing them.

See [transaction staging](docs/STAGING.md).

The current prototype supports transitional Debian archives
and validates their internal package metadata.

## Development packaging

Heimdall provides a reusable transitional package builder
and a signed package staging smoke test.

See [development packaging](docs/PACKAGING.md).

## Experimental deployment

Heimdall includes an isolated generation deployment prototype
for testing installation, activation and rollback.

See [experimental deployment](docs/DEPLOYMENT.md).
