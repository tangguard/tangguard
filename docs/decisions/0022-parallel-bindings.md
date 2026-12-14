# ADR-0022: Migrate with parallel Clevis bindings

Accepted · 2026-12-14 · [RFC-002](https://github.com/tangguard/tangguard/issues/2) closed as not planned

## Context

Clevis can add a second binding in a free LUKS keyslot. Importing shared Tang keys and serving legacy root URLs would complicate device isolation without being necessary for migration.

## Decision

Provision fresh keys and a device-specific URL for each device. Keep the original service available while following the [migration checks](../testing.md#operator-only-migration-plan). TangGuard will neither import legacy Tang keys nor serve a legacy root endpoint.

## Consequences

Migration requires a free slot and temporary overlap. The old binding can still allow unattended recovery until retired, so verify the new slot independently before removing the old one. This decision does not change backup restoration or retention of historical TangGuard keys during rotation.
