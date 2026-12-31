# Recovery architecture

```mermaid
flowchart LR
  C[Clevis] -->|direct HTTP| R
  C -.->|optional HTTPS| N[Reverse proxy]
  N -.->|private HTTP| R
  subgraph TangGuard
    R[Recovery :9090] --> G[Policy and device registry]
    B[Private mTLS :9443] <--> G
    A[Local admin socket] --> G
    G -->|one request via stdio| W[Upstream Tang worker]
  end
  L[Local CLI] -->|Unix socket| A
  W --> K[(Device keys)]
  H[Home Assistant integration] -->|outbound WSS| B
  H <--> P[Companion app]
```

Choose one recovery path per deployment. The backend listener terminates mTLS directly in Go. Each backend initiates its own connection. No HA administrator token belongs on the VPS. Omit the backend listener and PKI when no policy uses external responders or observers. See [ADR-0023](decisions/0023-standalone-transport.md).

## What happens at boot?

1. A **device** is a named recovery domain with one opaque URL identifier, an independent set of signing and exchange keys, source rules and a policy. Several volumes may share that domain. A **kid** identifies an exchange key during recovery, not a disk.
2. TangGuard validates the raw route and trusted source. It forwards permitted advertisement requests without asking for approval. Unattended recovery checks local policy only.
3. For protected recovery, the first eligible POST creates a **pending request** and fails promptly. The **backend** is an authenticated remote authority permitted to decide for that device. The client must retry. No original HTTP request waits on a human.
4. [Source candidates](decisions/0041-source-scoped-decisions.md) expire independently. Review them through the [local CLI](specifications/administration.md#local-recovery-decisions) or an optional backend notification. Approval selects one exact source and key; denial blocks one IP across keys indefinitely. Local disablement blocks the whole device.
5. An accepted approval creates a **grant**: a small number of matching future forwards within a short window. The caller that consumes a permit might differ from the original caller. TangGuard relays the authorized exchange to upstream Tang; it cannot tell whether LUKS opened.
6. On restart, revalidate committed grants locally [even if the issuer is offline](decisions/0050-committed-grant-continuity.md). [Resume eligible server state](decisions/0039-authorization-continuity.md) without repeating an acknowledged alert, renewing a grant or accepting old session actions.

## Boundaries

Fleet YAML defines deployment settings and named policies, including [per-backend permissions](decisions/0044-backend-permissions.md). The local CLI manages device and backend registrations, assignments and key inventory. Each independent server owns its state. A [standby restore](deployment/backup-and-restore.md) of the same identity requires fencing, keys and current restrictions as well as YAML. See [ADR-0018](decisions/0018-persistent-operational-metadata.md).

TangGuard enforces routing, limits, source rules and grant consumption even without a proxy. Only the worker implements the Tang exchange. Packaging it in the server container puts private key storage inside the VPS trust boundary. Do not mount a container runtime socket.

Home Assistant must be able to boot while the integration, phone and approval transport are offline. Consolidation means failure of TangGuard itself affects **all** devices. Operators needing independence from TangGuard must keep a separate unattended service. Never make DNS, network, HA or other approval prerequisites depend exclusively on protected recovery.

## Evolution from the Tang Auth proposal

The original design used two external Tang instances, exact IPv6 identities, Nginx `auth_request` and a VPS connection to the HA API. The new design replaces those interfaces. Preserve bounded decisions, key separation, manual recovery and negative migration tests. The old 204 subrequest contract does not apply to the public proxy.
