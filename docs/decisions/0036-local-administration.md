# ADR-0036: One operational writer behind a local socket

Accepted · 2026-12-16 · [TG-003](https://github.com/tangguard/tangguard/issues/11)

## Context

Running a second CLI image against persistent state could migrate it ahead of the installed service. Offline writes would also need a second path for policy evaluation, key publication and invalidation of live authorization.

## Decision

Only the pinned daemon owns operational mutations and migrations. Keep the instance lock through startup, request handling and shutdown. Route administration through a [versioned HTTP API on a private Unix socket](../specifications/administration.md). Authenticate the local service UID in both directions. Never listen for administration on TCP or let a client submit SQL, executable names or server-side filesystem paths.

Offline `init` can publish a fresh installation. On existing state it performs read-only verification only. File-only validation and version reporting need no daemon. Explicit offline diagnostics require the lock, reject an outstanding journal and open SQLite read-only. Socket failure never selects an offline path. Future disaster recovery requires separate, fenced procedures.

## Consequences

The CLI must speak a supported protocol but need not implement older database schemas to administer a running service. Automation starts the daemon before provisioning. Run the CLI as the service user; access to that account grants local administration. Keep workers and unrelated workloads out of that trust boundary. The runtime directory must be prepared by the service manager. No separate maintenance daemon or RPC dependency is required.
