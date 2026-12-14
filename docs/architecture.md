# Recovery architecture

```mermaid
flowchart LR
  C[Clevis] -->|HTTPS| N[Nginx]
  N -->|private HTTP| G[TangGuard]
  G -->|per-device request| W[Upstream Tang worker]
  W --> K[(Device keys)]
  H[Home Assistant integration] -->|outbound mTLS WSS| B[Backend listener]
  B <--> G
  H <--> P[Companion app]
```

The backend listener is logically separate from public Clevis routes. TLS termination for it is open (RFC-003). Both directions of the approval exchange use the connection initiated at home. No HA administrator token belongs on the VPS.

## What happens at boot?

1. A **device** is a named recovery domain with one opaque URL identifier, an independent set of signing and exchange keys, source rules and a policy. Several volumes may share that domain. A **kid** identifies an exchange key during recovery, not a disk.
2. TangGuard validates the raw route and trusted source. It forwards permitted advertisement requests without asking for approval. Unattended recovery checks local policy only.
3. For protected recovery, the first eligible POST creates a **pending request** and fails promptly. The **backend** is an authenticated remote authority permitted to decide for that device. The client must retry. No original HTTP request waits on a human.
4. An accepted decision creates a **grant**: a small number of matching future forwards within a short window. The caller that consumes a permit might differ from the original caller. TangGuard relays the authorized exchange to upstream Tang; it cannot tell whether LUKS opened.

## Boundaries

Nginx owns public TLS, coarse limits and trusted source metadata. TangGuard owns all device routing, policy and grant consumption. Only the worker implements the Tang protocol. Packaging it in the server container puts private key storage inside the VPS trust boundary. Do not mount a container runtime socket.

Home Assistant must be able to boot while the integration, phone and approval transport are offline. Consolidation means failure of TangGuard itself affects **all** devices. Operators needing independence from TangGuard must keep a separate unattended service. Never make DNS, network, HA or other approval prerequisites depend exclusively on protected recovery.

## Evolution from the Tang Auth proposal

The original design used two external Tang instances, exact IPv6 identities, Nginx `auth_request` and a VPS connection to the HA API. The new design replaces those interfaces. Preserve bounded decisions, key separation, manual recovery and negative migration tests. The old 204 subrequest contract does not apply to the public proxy.
