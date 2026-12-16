# ADR-0026: Independent bindings provide alternate recovery paths

Accepted · 2026-12-15 · [RFC-012](../research/RFC-012.md)

**Separate timing profile superseded by [ADR-0031](0031-protected-retry-window.md).** Grouping remains opt-in.

## Context

Replicating one identity requires consistent keys, restrictions and decisions plus fencing during promotion. Separate LUKS slots can instead bind a volume to unrelated servers. The tested unlockers try slots sequentially, so a slow first path can still block a healthy second path.

## Decision

Prefer two independent installations for optional recovery redundancy where either is trusted to unlock and measured failover fits the boot budget. Each owns a distinct URL, registration, Tang key set, state, backend identity and backups. Keep a tested manual slot. Do not promise bounded failover from slot count alone. Clustering, shared live state and automatic replica promotion are outside v1.

Each server evaluates its own policy. Notifications are independent by default. Home Assistant alone may explicitly group immutable registration IDs scoped to trusted entries. Require equal canonical source IPs; never infer membership from names, addresses or timing. One operator action can cover several requests, each decided individually on its issuing session. Denial covers only pending matches. Approval may include previously unseen members of the original session set within a fixed 120-second window. Require [bounded approvals](../protocol/README.md#optional-bounded-approval) and stop new decisions on consumption or invalidation. See [commissioning](../deployment/independent-bindings.md).

## Consequences

This is OR authorization, not quorum. A weaker path weakens the volume. A denial or suspension on A cannot prohibit recovery through B. A shared approver remains a common dependency. A stalled B can prevent consumption of a valid grant at A, as observed on Rocky 10. An opt-in 120-second inactivity and grant policy trades longer exposure for retry margin. Never extend grants automatically. One grouped approval may yield one forward per server. An operator needing global veto, global single use or a strict recovery deadline cannot rely on this arrangement alone.
