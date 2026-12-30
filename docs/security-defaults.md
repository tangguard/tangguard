# Security defaults and evidence

These are design defaults, not automatic compliance guarantees. Keep the policy owner, operational cost and verification evidence alongside each value.

## Tang key maintenance

The [Tang manual](https://github.com/latchset/tang/blob/master/doc/tang.8.adoc#key-rotation) and [Red Hat guidance](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/secure-deploy_and_manage_tang_servers#rotating-tang-server-keys-and-updating-bindings-on-clients) recommend periodic rotation and client migration without prescribing a fixed interval. [NIST SP 800-57 Part 1 Rev. 5, §5.3, Table 1](https://doi.org/10.6028/NIST.SP.800-57pt1r5) suggests 1–3 years for private signature keys and 1–2 years for private static key-agreement keys. These are analogous roles, not a Tang-specific mandate or proof of an optimal lifetime.

| Default | Basis and trade-off |
|---|---|
| Recommend rotation after 365 days for both roles | Conservative end of both ranges. Shorter periods increase migration work. |
| Warn 30 days before the recommendation | TangGuard planning allowance, not a standard. |
| Review retained exchange keys 90 days after supersession | TangGuard migration follow-up, not a deletion deadline. |
| Never expire, rotate or delete based on age | Existing bindings can require old keys. An advisory never blocks recovery. |

Configure per named policy, including unattended policies. The CLI works without a backend; Home Assistant is an optional read-only consumer. Illustrative fragment:

```yaml
policies:
  protected:
    approval: {mode: required}
    backends:
      home: {observe: true}
    key_rotation:
      enabled: true
      recommended_interval: 365d
      warning_period: 30d
      historical_review_after: 90d
```

Omission uses the defaults. `enabled: false` suppresses age reminders, not inventory or integrity failures. Require positive whole days (`d` = 24 hours), representable arithmetic and a warning period shorter than the interval. Use original generation timestamps, never file modification times, last restart, restore or policy assignment. Track signing and exchange dates separately if different. For each active role:

- `due_at = generated_at + recommended_interval`; `warning_at = due_at - warning_period`.
- Report `current` before warning, `upcoming` from warning inclusive and `due` from due inclusive. Report `disabled` when opted out. Missing or unreliable dates yield `unknown`, never a fresh key age.
- Track each retained exchange key from its own `superseded_at`. Report the retained count, count due for review and earliest outstanding review date independently of active rotation. A new generation must not reset an older review.

The server evaluates all dates in UTC and recomputes on policy, inventory and time boundaries. A disconnected backend must mark status unavailable rather than infer health. No last-use history is required.

### Acting on a warning

Inspect the named installation and device. Verify manual recovery and a current backup. Rotate locally, back up the new generation, migrate and independently test every affected Clevis binding, then review retained keys and old header backups before explicit retirement. Rotation alone does not migrate a client. Neither age nor a lack of traffic proves retirement is safe. Treat suspected compromise immediately; a copied old key is not neutralized by changing advertisements.

## Recovery interaction

The [protected defaults](decisions/0031-protected-retry-window.md) allow 120 seconds of inactivity and one forward within 120 seconds of approval on every server. [RFC-012](research/RFC-012.md) measured retry gaps around 75 seconds. Avoiding unnecessary repeat prompts is a project judgment: an unused grant also remains exposed longer to a matching requester. [Denial is indefinite](decisions/0040-reversible-decisions.md), independent of both timers. See [shorter settings and overrides](specifications/configuration.md#effective-approval-settings).
