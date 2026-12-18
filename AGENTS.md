# Working in tangguard

Preserve third-party notices and check [redistribution obligations](docs/licensing.md). Never add a DCO sign-off for a human.

Read README.md and the linked requirements before implementing an issue. Own server policy, worker isolation and the canonical protocol. Review docs/decisions before changing trust boundaries.

TangGuard uses GitHub Issues exclusively. Link PRs to the owning issue (e.g. `Closes #1`). Do not request Azure Boards IDs or add `AB#` references.

Use the owning GitHub issue for status and link dependencies across repositories. Update affected specifications and acceptance evidence. New architecture decisions belong in tangguard/tangguard.

Follow [secure engineering](docs/secure-engineering.md) and [dependency admission](docs/dependencies.md). Prefer standard libraries and approved upstream packages. No new third-party runtime dependency without documented justification and explicit project administrator approval. Research use is not production approval.

Verification: follow [development and CI](docs/development.md). Run `./scripts/dev check`, `cross` and `vulncheck` as applicable. Keep research modules separate. Document checks that cannot run.

Never deploy, operate on real disks or commit credentials, private keys or raw event data. Protected recovery fails closed. Never regenerate missing keys. Until [ADR-0039](docs/decisions/0039-authorization-continuity.md) merges, never persist approvals. After merge, only its bounded server records may persist; never persist sessions, client actions or group windows.
