# Desktop verification — 2026-11-02

Runtime code/tag: `v0.1.0-alpha.2`, commit
`aa456b24b3c792361004a694987c139f30a61c92`.

[CI checks](https://github.com/guoxianzhe/dsh-oauth/actions/runs/41441767647)
passed: syntax, 12 automated tests, dependency audit and package dry-run. The
reviewed local source tree equals the remote tree at that commit. Documentation
may advance independently after the tag; release tags are not rewritten.

Actual DSH Desktop `0.2.1-rc.2`, standard preset, against a local OAuth/MCP fixture:

| Check | Result |
| --- | --- |
| Install from a pinned public GitHub commit | Passed |
| Native configuration GUI | Passed |
| Browser code + PKCE callback | Passed |
| Authenticated read-only echo | Passed |
| MCP application error guidance and receipt | Passed; no grant operation followed the guidance |
| Cold restart with stored credentials | Connected and echoed without another browser sign-in |
| Automatic refresh with one-second access tokens | 4 refreshes observed in the final complete fixture |
| Business writes in the fixture | 0 |
| Logout and subsequent status | signed_out |
| Test cleanup | Tokens removed, mock URL cleared, HTTP-loopback option disabled |

The installed core sources, package manifest and patch matched the reviewed
files. The installed SDK was 2.4.0 with Zod 4.6.7. DSH profile dependency resolution
can differ from the development lockfile; audit the target profile separately.
The lockfile and CI are not a claim that every future installation is identical.

This is protocol and Desktop integration acceptance using simulated accounts.
No production account or business service was used. Other DSH versions, hosted
Web, and production MCP service authorization require separate acceptance.

The earlier `alpha.1` failed a Desktop cold-start check. It is not recommended;
its tag is retained rather than silently replaced.

## Authorization guidance patch

The alpha.2 runtime also completed browser sign-in, tool discovery, an authorized
business READ and credential reconnect against a real deployment. Before the user
granted the new client access, JSON-RPC authorization guidance was incorrectly
hidden behind a generic error. The alpha.3 patch preserves only bounded recovery
fields and links to configured origins, excluding raw exception messages and
unrelated data. Automated adapter tests cover the actual SDK ProtocolError path,
foreign/credential-bearing links and exclusion of private fields. Alpha.3 Desktop acceptance is recorded below; alpha.2 evidence is not relabeled.


## Alpha.3 Desktop acceptance

Runtime tag `v0.1.0-alpha.3` points to
`a29cfd09b9b713b130f189752601473984f4f4fc`.
[CI checks](https://github.com/guoxianzhe/dsh-oauth/actions/runs/41457468157)
passed with 13 automated tests, syntax checks, dependency audit (zero findings)
and package dry-run.

After explicit user confirmation, DSH Desktop 0.2.1-rc.2 installed the reviewed
local alpha.3 sources through its GUI and performed a full Harness restart.
The HTTPS configuration and stored credentials survived. Without another browser
sign-in, status was connected and a real authorized business READ succeeded.
A guide-only request for an ungranted service returned the expected authorization
reason, title, three steps, a trusted-origin link and trace identifier. The link
was not opened and no permissions were changed. No business WRITE was executed.
Natural production-token expiry/refresh was not observed in this run; prior mock
refresh results remain separate.

## Alpha.4 Harness compatibility — 2026-12-10

Candidate package `0.1.0-alpha.4` declares exactly Harness `0.2.1-rc.2` and
`0.2.2-rc.5`. Its optional host peers accept those two credential/tool releases
and their Cordis `~4.0.5` / `~4.1.0` runtimes. Earlier tags remain unchanged.
No compatibility waiver or user profile modification is part of this change.

The published packages for both releases were compared. The credential record
and authorization-flow contracts are retained; configuration form contracts
are unchanged. Although the newer tool runtime separates its executor, the
plugin's registration, canonical output and cancellation interfaces remain
supported. OAuth protocol and credential keys are unchanged.

The same integration test ran against actual published Cordis, tool registry
and file-backed credential services for **each** release in an isolated host.
It passed fixture PKCE sign-in, tool READ, credential persistence, full context
disposal, cold reconnect without another sign-in, logout and removal of remote
tools and credential records. Fixture business writes: zero. The new-release
test first failed against alpha.3's missing compatibility declaration.

The existing 13 SDK/security/adapter tests and syntax checks pass. The isolated
host test is skipped unless `DSH_TEST_HOST` is set; CI runs a separate matrix
for both releases. Dependency audit exposed an existing Windows command-spawn
advisory in the old lockfile; only the compatible `cross-spawn` transitive
version was updated, and the new lockfile audits with zero findings. Package
dry-run contains only the declared generic plugin files.

These are automated host/protocol results, not Desktop GUI installation or
production-account acceptance on `0.2.2-rc.5`. The local Desktop still bundles
the older Harness. No personal credentials were read, no Desktop task was
interrupted, and no production OAuth or business operation was performed.
GitHub CI and any later Desktop acceptance must be recorded separately.
