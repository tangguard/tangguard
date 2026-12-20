# Reporting security concerns

For dependency concerns identify the affected image digest, package revision and advisory if known. Maintainers should verify linkage and distribution backports, assess exposure and track remediation privately. Follow the [update policy](docs/dependencies.md) without waiting for a Tang release.

## Report privately

Use [Report a vulnerability](https://github.com/tangguard/tangguard/security/advisories/new)
in this repository's Security tab. If the private form is unavailable,
contact the organization maintainers directly to arrange a private channel.
Do not post exploit details, logs or credentials in issues, PRs or public
discussion. Please coordinate disclosure with the maintainers while they
assess impact, prepare a fix and verify it.

## Support during the alpha

See [accepted security risks](docs/security/accepted-risks.md) for known
issues, affected releases, mitigations and review dates. Report new evidence
through the private channel above.

Reports are welcome against `main` and the newest published server alpha.
Fixes target `main` and a subsequent release; older alphas receive no
backports. This is a volunteer project with no guaranteed response time.
No alpha is supported for production or real disk bindings.

Include affected versions, trust boundary and a minimal redacted reproduction using synthetic inputs. Never send actual recovery material, credentials or notification events. See the [shared threat model](https://github.com/tangguard/tangguard/blob/main/docs/threat-model.md).
