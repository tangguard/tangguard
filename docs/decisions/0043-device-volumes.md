# ADR-0043: Set the recovery budget per device

Accepted · 2026-12-22 · Supersedes the forward count in
[ADR-0031](0031-protected-retry-window.md), not its timing limits.

Machines sharing a policy can have different numbers of encrypted volumes.
Require an explicit volume count (1–255) on each new registration, including
staged and unattended devices. Use it as the maximum forwards per approval
only when approval is required. Schema 8 assigns one to every existing
registration. Remove the policy setting rather than carrying it forward.

A larger budget permits more matching requests from the same source and
exchange key. Show the count before approval. Debit before forwarding,
including on downstream failure. A retry can consume another permit for the
same volume; report consumption, never successful unlocks or boot completion.
The count does not increase concurrency or extend the grant deadline.

Changing the count invalidates pending requests and grants in the same
transaction. Preserve denials and spent-permit history. On migration, apply
normal startup reconciliation to incompatible positive authority. Never
rewrite the budget of an existing grant to match a new assignment.
