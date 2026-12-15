# Redundant recovery with independent bindings

Use this design when either server may independently facilitate recovery. It provides alternative credentials for one volume, **not** a guarantee that the boot agent reaches the second server before its deadline. See [measurements](../research/RFC-012.md) and [ADR-0026](../decisions/0026-independent-bindings.md).

## Provisioning plan

1. Keep a verified manual passphrase, protected header backup and console access. Inventory free LUKS2 slots. Rehearse on a disposable volume first.
2. Deploy A and B in distinct failure domains. Give each a stable URL, independent keys, device registration, backend credentials and backup. Do not clone the first installation. Fleet tooling may distribute common policy definitions; separately verify the actual assignment, overrides, approved operators and observed boot sources on each server.
3. Authenticate each signing thumbprint independently. Bind each URL to a separate free slot. Keep an inventory linking volume, slot, server identity, registration and exchange key. Rebuild boot artifacts as required by the distribution and verify early networking and any TLS trust for both paths.
4. For protected recovery use separate backend sessions. With Home Assistant, configure separate entries and distinguish prompts by server. The first server returning 403 may still be awaiting approval when the other server gets its own request. Approve only one expected path. Let the other expire from inactivity; do not infer unlock from permit consumption.

## Commissioning and outages

- On the target initramfs verify A alone, then B alone. Identify the successful exchange, not just a successful boot. Record slot order and time to the alternate under refusal, missing DNS, **silent packet loss** and a stalled response. Compare with the actual password-agent deadline and operator recovery objective. Repeat after changing Clevis, Dracut, proxy or network settings.
- Verify that both protected paths reject unapproved recovery. Test temporary service failure, independent delayed approvals and a local denial on one server while the other is still eligible. Verify manual recovery with both offline. Keep prompt error responses short. Server-side HTTP limits cannot bound a connection that never reaches the server.
- For an unexpected request or lost laptop, restrict **every** independent registration. A denial cooldown on one does not propagate. Check for additional slots and old header copies. A shared Home Assistant, DNS resolver, gateway, CA or power supply can still take both paths down.
- If an unresponsive path blocks boot, use the manual prompt or the installation's recovery procedure. Do not remove approval requirements to improve availability.

Also test the reverse order: if A requests approval and B then stalls, the client can stop retrying A long enough for its 30-second inactivity timer or an approved grant to expire. A later interaction may trigger a fresh notification. A notification from A does not guarantee that the unlocker can immediately return to A. Verify this with actual server timers before relying on delayed approvals.

If measured gaps exceed the grant window, treat protected automatic failover as unverified. Investigate client-side connection and overall request deadlines on the specific boot image. Do not silently lengthen grants or assume that a reverse proxy can time out traffic it never receives.

## Rotation, loss and replacement

Work on one authority at a time. Verify the surviving path, preserve historical exchange keys and migrate the changed binding in a free slot using [parallel binding checks](../decisions/0022-parallel-bindings.md). Test the new slot independently before removing its predecessor. Update backups and the slot inventory. A fresh server at an old URL cannot recover a binding made with lost keys.

If restoring the **same identity**, fence the previous copy first and reconcile its keys and prohibitions. This is disaster recovery, distinct from operating a second independent installation.
