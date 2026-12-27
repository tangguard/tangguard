# Reporting security concerns

For dependency concerns identify the affected image digest, package revision and advisory if known. Maintainers should verify linkage and distribution backports, assess exposure and track remediation privately. Follow the [update policy](docs/dependencies.md) without waiting for a Tang release.

## Report privately

Sign in to GitHub and use [Report a vulnerability](https://github.com/tangguard/tangguard/security/advisories/new)
in this repository's Security tab. A sign-in prompt is expected if you
follow the link while signed out. If the private form is unavailable,
contact the organization maintainers directly to arrange a private channel.
Do not post exploit details, logs or credentials in issues, PRs or public
discussion. Please coordinate disclosure with the maintainers while they
assess impact, prepare a fix and verify it.

## Support during alpha and beta

See [accepted security risks](docs/security/accepted-risks.md) for known
issues, affected releases, mitigations and review dates. Report new evidence
through the private channel above.

Routine security monitoring covers `main` and only the newest published
server prerelease. A new alpha or beta supersedes the previous release
on publication. Fixes target `main` and a subsequent release. Superseded
versions receive no backports, routine triage or scheduled risk reviews.
We may still identify affected older versions in advisories and test
upgrade paths. Historical images, sources, verification evidence and
security decisions remain available.

The [daily dependency watch](docs/native-monitoring.md) continues.
Review unchanged accepted risks within 30 days of each decision, sooner
for higher-risk findings or on relevant advisories, supported fixes,
changed exposure or new evidence. Assess every release candidate
independently before publication. Revisit support before the first stable
release.

This is a volunteer project with no guaranteed response time.
No alpha or beta is supported for production. Published standalone alphas target experimental use of
the standalone server with [non-production encrypted volumes](docs/alpha.md#evaluate-a-non-production-volume).
Keep a separately tested passphrase, current backups and console access.
Key rotation is unavailable. The [standalone review and recovery trials](docs/research/TG-018.md)
do not replace independent review of the integrated release. Development,
security review and reproductions must use disposable fixtures.

Include affected versions, trust boundary and a minimal redacted reproduction using synthetic inputs. Never send actual recovery material, credentials or notification events. See the [shared threat model](https://github.com/tangguard/tangguard/blob/main/docs/threat-model.md).
