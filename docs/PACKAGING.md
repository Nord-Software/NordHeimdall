# Heimdall Development Packaging

Package identity: nord-heimdall

The development package places the maintenance implementation
in the native Nord system services environment:

    /ApplicationSpace/NordOS/System/Services/Heimdall

A transitional command entry point is provided at:

    /usr/bin/heimdall

The Debian archive is a temporary distribution format.

The package builder does not install packages or invoke APT.
No package maintenance scripts are included.

The smoke test extracts the package into a temporary directory,
executes its read-only inventory command and stages the package
using a temporary signed development composition.

Development verification keys do not establish production trust.

The service is currently a command-line prototype, not a
privileged background daemon.

## Build

    ./distribution/build-package /path/to/output

## Test

    ./tests/smoke-package /path/to/package.deb

## Outstanding requirements

- Protected transaction storage.
- Production release trust policy.
- Dependency validation.
- Deployment and activation.
- Rollback and recovery.
- Service authorization.
- Native Thor package integration.
