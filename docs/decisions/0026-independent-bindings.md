# ADR-0026: Independent bindings provide alternate recovery paths

Accepted · 2026-12-15 · [RFC-012](../research/RFC-012.md)

## Context

Replicating one identity requires consistent keys, restrictions and decisions plus fencing during promotion. Separate LUKS slots can instead bind a volume to unrelated servers. The tested unlockers try slots sequentially, so a slow first path can still block a healthy second path.

## Decision

Prefer two independent installations for optional recovery redundancy where either is trusted to unlock and measured failover fits the boot budget. Each owns a distinct URL, registration, Tang key set, state, backend identity and backups. Keep a tested manual slot. Do not promise bounded failover from slot count alone. Clustering, shared live state and automatic replica promotion are outside v1.

Each server evaluates its own policy. Never infer a group from matching labels, source addresses or timing. Route each approval or denial only to the issuing server and session. Keep notifications independent and identify the server. No automatic grouping or decision fan-out.

## Consequences

This is OR authorization, not quorum. A weaker path weakens the volume. A denial or suspension on A cannot prohibit recovery through B. A shared approver remains a common dependency. A stalled B can prevent consumption of a valid grant at A, as observed on Rocky 10. Do not extend grants automatically. An operator needing global veto or a strict recovery deadline cannot rely on this arrangement alone. Follow the [commissioning guide](../deployment/independent-bindings.md).
