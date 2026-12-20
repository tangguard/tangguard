# Contributing

Start with [development and CI](docs/development.md) for container and native commands, toolchain updates and compatibility policy.

[Report suspected vulnerabilities privately](SECURITY.md). For other bugs,
use a disposable reproduction. Include the version, platform, expected
behavior and actual result. Omit real device URLs, source addresses, keys,
approval IDs, encrypted payloads and unredacted logs. Fork workflows may
wait for maintainer approval; do not send credentials to unblock a run.

Contributions are under [Apache-2.0](LICENSE), without copyright assignment. External contributors must read [DCO 1.1](https://developercertificate.org/) and personally sign off each new commit with `git commit -s` only if they can certify it. Sign-offs publish your name and email with the commit. Review AI-assisted work yourself; agents cannot certify for you. Identify third-party sources and retain notices. See [redistribution checks](docs/licensing.md).

Follow the [engineering standard](docs/secure-engineering.md) and [dependency register](docs/dependencies.md). Cite affected invariants and test negative paths. Review Go modules, native linkage and distribution packages together. Document administrator approval before adding third-party runtime dependencies. Research pins are not approvals.

Pick an issue from the [cross-repository roadmap](https://github.com/tangguard/tangguard/blob/main/ROADMAP.md). Check its dependencies and reference the requirement IDs in your change. Research issues should record evidence, limitations and a recommendation, including rejected alternatives. Propose design changes in the server repository first.

Use small reviewable changes and synthetic fixtures. Include relevant checks, limitations and migration effects. Keep task status in GitHub Issues. Verify licensing and disclosure arrangements before publishing.
