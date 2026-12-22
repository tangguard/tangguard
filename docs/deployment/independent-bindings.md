# Redundant recovery with independent bindings

Use this design when either server may independently facilitate recovery. It provides alternative credentials for one volume, **not** a guarantee that the boot agent reaches the second server before its deadline. See [measurements](../research/RFC-012.md) and [ADR-0026](../decisions/0026-independent-bindings.md).

## Provisioning plan

1. Keep a verified manual passphrase, protected header backup and console access. Inventory free LUKS2 slots. Rehearse on a disposable volume first.
2. Deploy A and B in distinct failure domains. Give each a stable URL, independent keys, device registration, backend credentials and backup. Do not clone the first installation. Fleet tooling may distribute common policy definitions; separately verify the actual assignment, overrides, approved operators and observed boot sources on each server.
3. Authenticate each signing thumbprint independently. Bind each URL to a separate free slot. Keep an inventory linking volume, slot, server identity, registration and exchange key. Rebuild boot artifacts as required by the distribution and verify early networking and any TLS trust for both paths.
4. For protected recovery use separate backend sessions. Configure a Home Assistant entry for each installation. By default approve one expected path and let the other expire. Consumption does not prove unlock.

## Protected redundancy

Assign the ordinary protected policy independently on each server. Both timers default to [120 seconds](../decisions/0031-protected-retry-window.md). The volume count sets the ordinary permit budget. Check effective settings: explicit shorter values still apply. The following [M4 policy design](../specifications/configuration.md#backend-access-m4-design) is not accepted by the standalone loader.

```yaml
policies:
  protected:
    approval:
      mode: required
    backends:
      home:
        respond: true
```

Inactivity runs from the last eligible request; grant lifetime runs from approval. Neither timer makes Clevis retry faster. Test both an early approval and one made while the alternate connection is stalled.

Optionally link the exact entry and registration pairs in [Home Assistant](https://github.com/tangguard/home-assistant/pull/9). One notification can cover matching requests and one approval can authorize each member once, including a late first request on an existing session. All grants share the original 120-second upper deadline. Confirm support for bounded approvals and clock accuracy between approval peers. Denial affects pending matches only. Inspect per-server results, especially when a server was offline.

**Mixed IPv4 and IPv6:** compare observed addresses at boot. Native IPv4 and IPv6 produce separate prompts even for the same laptop. Normalize IPv4-mapped IPv6 before comparison. Different NAT exits, VPN routes and temporary IPv6 addresses can also split prompts. Prefer consistent routing and address families for grouping; never use names or prefixes to bridge a mismatch. Independent recovery remains available.

## Commissioning and outages

- On the target initramfs verify A alone, then B alone. Identify the successful exchange, not just a successful boot. Record slot order and time to the alternate under refusal, missing DNS, **silent packet loss** and a stalled response. Compare with the actual password-agent deadline and operator recovery objective. Repeat after changing Clevis, Dracut, proxy or network settings.
- Verify that both protected paths reject unapproved recovery. Test temporary service failure, independent delayed approvals and a local denial on one server while the other is still eligible. Verify manual recovery with both offline. Keep prompt error responses short. Server-side HTTP limits cannot bound a connection that never reaches the server.
- For an unexpected request or lost laptop, restrict **every** independent registration. An indefinite denial on one does not propagate. Check for additional slots and old header copies. A shared Home Assistant, DNS resolver, gateway, CA or power supply can still take both paths down.
- If an unresponsive path blocks boot, use the manual prompt or the installation's recovery procedure. Do not remove approval requirements to improve availability.

Also test the reverse order: if A requests approval and B then stalls, the client can stop retrying A long enough for its inactivity timer or an approved grant to expire. A later interaction may trigger a fresh notification. A notification from A does not guarantee that the unlocker can immediately return to A. Verify this with actual server timers before relying on delayed approvals.

If measured gaps exceed the grant window, treat protected automatic failover as unverified. Investigate client-side connection and overall request deadlines on the specific boot image. Do not silently lengthen grants or assume that a reverse proxy can time out traffic it never receives.

## Rotation, loss and replacement

Work on one authority at a time. Verify the surviving path, preserve historical exchange keys and migrate the changed binding in a free slot using [parallel binding checks](../decisions/0022-parallel-bindings.md). Test the new slot independently before removing its predecessor. Update backups and the slot inventory. A fresh server at an old URL cannot recover a binding made with lost keys.

If restoring the **same identity**, fence the previous copy first and reconcile its keys and prohibitions. This is disaster recovery, distinct from operating a second independent installation.
