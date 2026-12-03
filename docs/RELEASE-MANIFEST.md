# Heimdall Release Manifest — Development Format 2

The release manifest defines a candidate NordOS maintenance
transition.

Required composition fields:

- formatVersion
- platformContract
- product
- architecture
- release
- packages

Each package record declares:

- fromVersion: exact required installed version, or null
  for an absent package.
- version: target package version.
- artifact: local artifact basename.
- size: exact artifact size in bytes.
- sha256: SHA-256 digest of the artifact.

The manifest is signed using Ed25519 in the development
implementation. Verification covers the exact manifest bytes.

The caller supplies the public verification key explicitly.

    ./heimdall verify-release composition.json \
        --signature composition.sig \
        --public-key release-public.pem \
        --artifacts ./artifacts

Successful verification establishes authenticity relative
to the supplied key, matching package baselines and
artifact integrity.

It does not authorize installation.

Production trust roots, key rotation, release sequencing,
anti-replay protection, remote discovery, dependency closure
and transactional deployment remain development requirements.

Package identities currently refer to transitional Debian
metadata. This format is not yet the final Thor package
or Forge composition contract.
