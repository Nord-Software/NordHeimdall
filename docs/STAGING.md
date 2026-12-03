# Heimdall Transaction Staging

Heimdall stages signed maintenance releases in isolated
transaction directories.

Each completed transaction contains:

- The signed release manifest.
- The detached signature.
- The caller-supplied verification key.
- Verified package artifacts.
- A transaction receipt.

Staging verifies the copied artifacts and checks the internal
package identity, version and architecture.

Incomplete transactions are not published as completed
transactions.

The current implementation supports Debian archives as
transitional payloads. It does not extract or install them,
execute package scripts or invoke APT.

Staging is not installation authorization.

The transaction directory is a development mechanism, not
yet a privileged system transaction store.

Before activation, Heimdall must revalidate trusted release
identity, artifact integrity, installed baseline and applicable
deployment policy.

Production trust roots, dependency closure, crash recovery
and protected system storage remain implementation work.
