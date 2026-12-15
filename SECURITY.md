# Reporting security concerns

For dependency concerns identify the affected image digest, package revision and advisory if known. Maintainers should verify linkage and distribution backports, assess exposure and track remediation privately. Follow the [update policy](docs/dependencies.md) without waiting for a Tang release.

Design stage; no supported releases. Contact the organization maintainers privately. Do not file exploitable details in ordinary issues. Establish a verified private reporting channel before publication.

Include affected versions, trust boundary and a minimal redacted reproduction using synthetic inputs. Never send actual recovery material, credentials or notification events. See the [shared threat model](https://github.com/tangguard/tangguard/blob/main/docs/threat-model.md).
