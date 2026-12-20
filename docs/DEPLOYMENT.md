# Experimental Generation Deployment

**Scope.** This page describes Heimdall's sandboxed system-generation
experiment. It is not the current Forge VM workflow or a production
OS updater. See the [independent desktop and foundation guide](https://github.com/serjykalstryke/NordOS/blob/main/docs/DEVELOPMENT.md)
for developer VM provisioning, and the [architecture specification](https://github.com/serjykalstryke/NordOS/blob/main/docs/architecture/HEIMDALL.md)
for the planned maintenance lifecycle.

Heimdall provides an unprivileged experimental deployment
backend operating exclusively in a temporary sandbox.

It demonstrates:

- Initial installation of a verified system component.
- Independently versioned installation generations.
- Reverification before activation.
- Explicitly permitted payload destinations.
- Pre-activation health checks.
- Atomic activation records.
- Preservation of the previous generation.
- Recovery from simulated pre-activation failure.
- Rollback to a previous working generation.
- Preservation of independent user content.

The sandbox backend supports only the Heimdall development
package. It never executes Debian maintainer scripts or
invokes APT.

Its inventory and activation records are independent of
the host package database.

The smoke test uses real Heimdall 0.3.0 and 0.4.0 packages.

This is not a production operating-system deployment backend.

System-wide dependency closure, privileged authorization,
persistent protected storage, boot integration, concurrency,
power-loss recovery, production trust and complete system
health validation remain outstanding.

The sandbox backend is not included in the installed
development package.
