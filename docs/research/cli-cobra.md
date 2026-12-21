# Cobra for tangguardctl: dependency review

2026-12-21 · [#126](https://github.com/tangguard/tangguard/issues/126) ·
[SEC-ENG-002](../dependencies.md) · [CLI-001](../specifications/operations.md)

**[Approved for local CLI use only](https://github.com/tangguard/tangguard/issues/126#issuecomment-7905516750).**
TangGuard maintainers own updates, release evidence and removal.

## Why use it?

The current CLI splits dispatch, usage and option parsing across multiple
files. A Go `flag.FlagSet` per command could handle individual options without
new dependencies. We would still maintain nested dispatch, help traversal,
shared flags and examples. Cobra can derive contextual help from the same
command tree used for execution. That benefit justifies two linked modules
if we retain TangGuard's validation and output contracts.

Scope: `cmd/tangguardctl` only, including [static shell completion](https://github.com/tangguard/tangguard/issues/126#issuecomment-7906409326).
No daemon or worker imports, Viper, generated documentation packages or new configuration sources.
The CLI runs with the operator's privileges. It can reach the same-UID
administration socket, initialize storage and request irreversible key
deletion. Dependencies share that authority, including access to arguments,
environment and accessible files. No credentials or keys are needed for help.

## Candidate inventory

Use the official stable Go modules, restricted to these versions for first
adoption. Cobra requests pflag v1.0.9; select the newer stable v1.1.0
explicitly for its flag parsing and output fixes. The older `go.mod` checksum
remains in the graph, not a second linked copy.

| Module and tagged commit | Use | License |
|---|---|---|
| [github.com/spf13/cobra v1.10.2](https://github.com/spf13/cobra/commit/88b30ab89da2d0d0abb153818746c5a2d30eccec) | Command tree and help, linked | Apache-2.0, `LICENSE.txt` |
| [github.com/spf13/pflag v1.1.0](https://github.com/spf13/pflag/commit/f8a990678a6d44385313e9b19e40737f889f9b14) | Flag parsing, linked | BSD-3-Clause, `LICENSE` |
| [github.com/inconshreveable/mousetrap v1.1.0](https://github.com/inconshreveable/mousetrap/commit/4e8053ee7ef85a6bd26368364a6d27f1641c1d21) | Windows console detection; downloaded source, absent from Linux binaries | Apache-2.0, `LICENSE` |

Other resolved modules were metadata only in the clean download. None is
approved for import by this proposal:

| Module | Edge and purpose | License |
|---|---|---|
| `github.com/cpuguy83/go-md2man/v2 v2.0.6` | Cobra documentation generation | MIT |
| `github.com/russross/blackfriday/v2 v2.1.0` | go-md2man's Markdown parser | BSD-2-Clause |
| `go.yaml.in/yaml/v3 v3.0.4` | Cobra documentation output; separate from server YAML v4 | MIT and Apache-2.0, retain NOTICE if distributed |
| `gopkg.in/check.v1 v0.0.0-20161208181325-20d25e280405` | YAML v3 test dependency | BSD-2-Clause |

## Evidence and limitations

In an isolated Go 1.27.5 module, built a root and one child command with
string and repeatable string-array options. Used the Go module proxy and
`sum.golang.org`; checked the three archive revisions against GitHub's
verified commits (not a claim of signed tags). Archive checksums:

```text
github.com/spf13/cobra v1.10.2 h1:DMTTonx5m65Ic0GOoRY2c16WCbHxOOw6xxezuLaBpcU=
github.com/spf13/pflag v1.1.0 h1:6W6MbVUrnMb8PEhjkqwsVLY7ryuzRfFHF4mQd7L94ag=
github.com/inconshreveable/mousetrap v1.1.0 h1:wN+x4NVGpMsO7ErUn/mUI3vEoE6Jt13X2s0bqwp9tc8=
```

`go mod download` in a fresh cache fetched those three ZIPs. `go mod verify`
and `go mod tidy -diff` passed. `go list -m all` and `go mod graph` produced
the inventory above. `go version -m` on `CGO_ENABLED=0` Linux AMD64 and ARM64
builds showed only Cobra and pflag as dependencies. Ran the AMD64 fixture;
ARM64 was cross-built and inspected, not executed.

Both [Cobra](https://github.com/spf13/cobra/releases/tag/v1.10.2) and
[pflag](https://github.com/spf13/pflag/releases/tag/v1.1.0) are widely
adopted, with upstream commits in December 2026. Cobra's latest stable
release was December 2025; pflag's was November 2026. Mousetrap has had
no commits since 2022; reconsider before any Windows support.
GitHub's advisory search returned no matches for the seven versions;
the three archive repositories listed no public security advisories.
`govulncheck` reported no findings in source and binary checks for both
fixture targets. These checks do not establish response times for future
vulnerabilities or cover the eventual integrated CLI. Monitor upstream
releases, Dependabot and Go advisories; recheck before integration and
rebuild affected binaries after fixes.

## Conditions for implementation

- The fixture accepted repeated singleton flags (last value won), treated
  `--reason --help` as a value and ran with `--help=false`. Reject ambiguous
  forms before side effects. Keep exact commands, strict positional counts,
  explicit purge confirmations and duplicate rejection. Use `StringArray`
  for repeated CIDRs so commas do not introduce additional sources.
- Use Cobra's bundled `completion`, `__complete` and `__completeNoDesc`
  for command and flag names only. Suppress file suggestions and disable
  Cobra's `BASH_COMP_DEBUG_FILE` output in the CLI. Never query the daemon
  or read installation data for suggestions.
- Construct a fresh command tree per invocation. Keep help local and
  side-effect free. Silence automatic error/usage output, control both
  streams, preserve exit codes 0/1/2 and JSON contracts, and avoid reflecting
  arbitrary argument values in diagnostics. Test invalid invocations and help
  with no daemon, including mutation and purge commands.
- After approval, link the decision in the register. Pin `go.mod` and
  `go.sum`, update the Makefile's exact module list and install both linked
  licenses with copyright notices. Preserve pflag's disclaimer and
  non-endorsement terms. Retain all three source ZIPs and their license
  files in the offline source bundle. Update `scripts/release/inventory.py`
  and `scripts/release/notices.py` and verify [redistribution](../licensing.md).
- Run module, race, cross-build, vulnerability, disposable runtime and release
  checks. Reconcile both binaries' build metadata with SPDX on both platforms,
  verify notice archives and reconstruct offline. Re-review new graph edges,
  licenses or privileges. If strict parsing requires a parallel parser,
  reconsider Cobra; retain independent handlers and fall back to `flag.FlagSet`
  plus a small command registry.
