# Heimdall: current capabilities

Heimdall coordinates NordOS maintenance. The working application lifecycle and
the experimental system-maintenance tools have different readiness levels.

| Workflow | Current state |
| --- | --- |
| Native application requests | A desktop account can submit an installation request in the independent developer VM. A request is not approval. |
| Review, installation and publication | Heimdall coordinates review and delegates package operations to Thor. Installation and publication remain separate authorized steps. |
| Registration and removal | The User API handles user-facing registration and launch. Heimdall exposes application removal and separate unprovisioning; these are not equivalent to deleting personal documents. |
| Release verification and staging | Local signed release inputs can be verified and staged. See [release format](RELEASE-MANIFEST.md) and [staging](STAGING.md). |
| System activation and recovery | The [generation experiment](DEPLOYMENT.md) is sandboxed. Forge VM deployment and rollback are separate development workflows, not a production Heimdall updater. |

See [NordOS developer workflows](https://github.com/serjykalstryke/NordOS/blob/main/docs/DEVELOPMENT.md)
for currently supported deployment and managed-install procedures.
