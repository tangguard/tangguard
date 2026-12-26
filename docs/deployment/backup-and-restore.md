# Backup, restore and standby promotion

Design requirements for OPS-002, not released CLI commands. Ansible can install the same image, Quadlet and read-only policies on a fleet. Each independent server needs its own registrations. A replacement serving **existing** bindings must recover the original identity, addresses and keys.

Keep one [installation directory](../decisions/0034-portable-installations.md) per independent server. Illustrative system Quadlet fragment, with the example pin replaced by the one printed at commissioning:

```ini
[Container]
Environment=TANGGUARD_INSTANCE_ID=6f0b2c85-84ae-4389-bbd0-f77f336b7d86
Volume=/srv/tangguard/config.yaml:/etc/tangguard/config.yaml:ro,Z
Volume=/srv/tangguard/data:/var/lib/tangguard:Z
Tmpfs=/run/tangguard:rw,nosuid,nodev,noexec
```

Provide the expected instance identity separately from shared policy YAML. Restrict the socket directory to the administrative identity and use the local CLI inside the container. Enforce worker read-only access independently of the daemon's writable metadata mount. Borgmatic can capture `/srv/tangguard` at a coordinated recovery point; include the installed service definition or retain its pin independently. Never treat a live directory traversal or `provisional.db` as a recovery point.

## Capture one recovery point

1. Stop administrative changes and recovery traffic. Take the instance lock, finish or roll back writes, close SQLite cleanly and freeze key rotation and PKI updates. Use the same barrier for an eventual online snapshot. Never copy a live database file independently of its journal or key generations.
2. Capture the complete database, all selected and retained key generations (including hidden historical JWKs), registration trust and server identity material, prohibitions, configuration snapshot and schema version. Flush pending activity before capture. The database may contain sensitive server interactions and unspent grants. Exclude runtime directories, sessions and offline CA signing keys.
3. Authenticate and encrypt the archive. Keep the decryption capability independently recoverable off-host. Bind paths, sizes, digests, instance ID, policy digest, schema and revision in an authenticated manifest. A checksum stored beside writable data alone does not prove authenticity. Reject unsafe paths, links, duplicate entries and unexpected files before extraction.
4. Verify the archive in isolation. Record the verified revision and configuration digest outside the server. Track subsequent security changes independently. Report backup required if the latest verified point is missing or behind. Back up after provisioning, rotation, scope or trust changes and revocations. Do not depend on a scheduled backup alone for recent denials.

## Recover without rebinding

1. **Fence the old primary first.** Prevent it from answering recovery requests, reconnecting to approval backends or accepting writes. Keep the replacement isolated. DNS changes alone cannot fence an old server.
2. Restore to a new private staging area with no live listeners. Verify archive authenticity, instance ID, database integrity and schema, active and historical key fingerprints, backend trust, effective policy references and permissions. Compare deployed YAML with the captured digest; review drift before activation. Never overwrite an active instance in place.
3. Compare the restored revision with independent records. Reconcile all later rotations, revocations, suspensions, denials and resets. A stale archive can validate perfectly yet re-enable a revoked identity. If a necessary key is absent, obtain a newer recovery point or use manual recovery; regenerating it cannot repair the binding. Keep unreconciled devices disabled. Do not promote if the affected set is unknown.
4. Validate server time for positive authority. Denials have no timeout. Apply the server authorization checks below. Rehearse existing disposable bindings on the replacement using the original URLs in isolated DNS or an isolated network. Verify denial and manual recovery as well as successful old and new bindings.
5. Promote one verified instance, restore routing and backend connectivity, then capture a new recovery point. Rebuild any returning former primary from the current authoritative state before reuse.

## After a device purge

Take a new coordinated backup after completion. Purge removes managed files and registrations from the active installation, not audit comments or earlier copies. Review Borgmatic retention, snapshots and replicas separately. Logical deletion is not forensic erasure.

Before starting a restored instance reconcile purge history against independently retained device IDs and revisions. An earlier backup can restore deleted keys and authorization; keep it fenced until later restrictions and purges have been reapplied. A backup containing a committed purge intent resumes deletion at daemon startup. Never substitute a replacement device based on its name.

## Server authorization after restore

Verify [host synchronization](../specifications/operations.md#host-time)
before evaluating the original UTC deadlines. An apparently valid time
inside a grant window is not proof of synchronization.

Unlike ordinary restart, a restored database can predate an accepted decision,
notification acknowledgement or debit even at the same administrative revision.
Before reconnecting, retire pending rows unless independently confirmed current.
Discard expired, untrusted, invalidated or known-spent authority. Never import
server state into another installation. Require fresh authentication and full
[resumption checks](../decisions/0039-authorization-continuity.md). An undetected
post-snapshot debit could allow another forward until the original grant end,
at most 120 seconds from approval, **not** from restore. Where this risk is
unacceptable keep the replacement fenced past that deadline. Never shorten
denials or skip reconciliation of later restrictions.

## Observer checkpoints (M4 design)

Include operational history and its metadata in the coordinated recovery
point. Before promoting a restored copy, fence the former writer and
rotate the [event stream identity](../protocol/observation.md#gaps-and-restore).
Even a numerically plausible checkpoint may refer to a discarded timeline.
Reconcile current policy before serving inventory or replay. Restore
does not recreate events missing from the backup.

## Restoring an approval backend

Home Assistant configuration backups can include the full client identity of each installation. Protect the live configuration directory, encrypted backups and downloaded copies; store the backup decryption capability separately. Treat an unprotected export like a private key. See [ADR-0028](../decisions/0028-backend-credential-recovery.md).

Stop the original backend first. Reconcile trusted servers, operator permissions, notification targets and group membership before enabling a restored entry. Reconnect using fresh sessions only. If a key is missing, mismatched, expired or retired, re-enroll; never re-enable a retired pin for convenience. For suspected disclosure revoke affected credentials locally on every server. A restored copy can authenticate after the original disconnects. Refresh backups after renewal and remember that older archives may contain old credentials.

## Availability boundary

For [managed PKI](private-pki.md), include the installation CA signing
key, server credentials, staged generations and rotation metadata in the
same protected backup. Treat a readable copy as signing authority.
Backend private keys belong to their respective clients. Before enabling
WSS reconcile trust generations, confirmations, active and staged pins,
deadlines, registrations and revocations against current trusted evidence.
Do not roll back trust or re-enable a retired pin. If continuity cannot
be verified, keep affected credentials unavailable pending explicit repair.

Restoring the **same server identity** is disaster recovery. Fence its previous instance. Do not share a writable SQLite volume or synchronize individual live files. Matching YAML does not replicate state. A backup interval implies potential data loss. Clustering and automatic replica promotion are outside v1.

Two **independent installations** may both serve traffic with separate URLs, key sets, registrations, decisions and backups. [RFC-012](https://github.com/tangguard/tangguard/issues/29) investigates binding each to its own LUKS slot. Either slot can unlock the volume; a denial on one server does not block the other.
