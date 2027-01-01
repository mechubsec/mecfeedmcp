# Lab validation: MISP to PAN-OS and SRX

The end-to-end run of [#5](https://github.com/mechubsec/mecfeedmcp/issues/5): indicators in MISP, a planned and approved feed change, a published snapshot, both firewalls pulling it, the vendor feed-status tools, and a rollback. Run on 2026-12-31 in a disposable lab. It is not a security review and nothing here is a release.

FortiGate and OPNsense were not run. Their formats are untested on devices; [#92](https://github.com/mechubsec/mecfeedmcp/issues/92) tracks them, with OpenCTI, outside 0.1.0.

## What ran

| Part | Version |
|---|---|
| `mecfeedmcp`, `mecfeed-serve` | commit `2d066f3`, installed from the LXC package on Debian 13 |
| MISP | 3.0.2 ([misp-docker](https://github.com/MISP/misp-docker)), loopback only, same host |
| PAN-OS | VM-Series 12.1.5, unlicensed, new disposable VM, management interface only |
| SRX | vSRX 26.2R1.7, a lab/CI firewall |
| MCP servers for the firewalls | `rustpanosmcp` 0.19.3 and `rustjunosmcp` 3.4.1 releases, then builds of the two fixes under [Findings](#findings); loopback only, on the feed host |

Principals were test tokens in this deployment: `planner` (actor type `agent`) and `approver` (actor type `human`), both driven by the person or agent running the test. The two firewall MCP servers ran in lab mode, which waives the second principal.

## Results

| Step | Result | Evidence |
|---|---|---|
| Read indicators from MISP | Passed | `list_indicators` returned the 4 seeded attributes: two addresses, one /24, one domain |
| Refuse bad changes | Passed | An allowlisted address, a private address and a duplicate of a live entry were each refused whole |
| Approval is enforced | Passed | `approve_feed_change` by the planner: `feed change approver must be a human principal`. `apply_feed_change` before approval: `feed change is not approved` |
| Publish version 1 and version 2 | Passed | `plan_feed_change`, `approve_feed_change`, `apply_feed_change` |
| PAN-OS EDL picks up a new version | Passed | `GET` 200 for version 2 on all three feeds 2 min 16 s after publish, no manual refresh |
| SRX dynamic address picks up a new version | Passed | `GET` 200 for version 2 on both feeds 43 s after publish, no manual refresh |
| `get_panos_feed_status` confirms | Passed | `valid`, `auth_valid`, and `content_etag` equal to serve's `ETag` on every feed, for versions 1, 2 and 3 |
| `get_srx_feed_status` confirms | **Failed** on 3.4.1, passed with [the fix](https://github.com/mechubsec/rustjunosmcp/pull/818) | 3.4.1 listed both feeds with no entries or status. The fixed build reported entries, mapped names and status through repeated publishes that added and removed an address |
| Rollback to version 1 (published as version 3) | Passed | The address added in version 2 left both firewalls: SRX after 8 s, PAN-OS after 5 min (its refresh interval) |
| Feed server down | Passed | With `mecfeed-serve` stopped for one SRX interval, the SRX kept its entries (`hold-interval`) and counted one download error |

Serve's `ETag` for the address feed, as PAN-OS reported it:

| Version | Address feed `ETag` (start) | Entries |
|---|---|---|
| 1 | `sha256-382486f7` | 1 |
| 2 | `sha256-6b5c7c5c` | 2 |
| 3 (rollback to 1) | `sha256-382486f7` | 1 |

## Findings

| Finding | Where | State |
|---|---|---|
| SRX takes a feed `password` of at most 32 letters and digits; `--generate-basic-password` printed 43 characters | `mecfeed-serve` | [#88](https://github.com/mechubsec/mecfeedmcp/pull/88) |
| The documented SRX subscription is rejected (`Missing mandatory statement: 'path'`); SRX `user-name` takes letters and digits only | `docs/operations.md` | [#88](https://github.com/mechubsec/mecfeedmcp/pull/88) |
| With feeds configured, Junos returns the dynamic-address summary as XML, so `get_srx_feed_status` reports no status; `address_name` is always null | `rustjunosmcp` | [rustjunosmcp#818](https://github.com/mechubsec/rustjunosmcp/pull/818) |
| `get_candidate_fingerprint` fails when an allowed XPath root does not exist yet, so a first subscription cannot be planned on a new firewall | `rustpanosmcp` | [rustpanosmcp#341](https://github.com/mechubsec/rustpanosmcp/pull/341) |
| For one refresh after a download that changed the entries, the SRX reports feed status `255`, then `10`; the download itself is logged as succeeded | Junos behaviour | Handled in [rustjunosmcp#818](https://github.com/mechubsec/rustjunosmcp/pull/818) |
| An SSL profile whose CA profile has no loaded certificate fails the commit check, and the MCP change set says only `configuration check-out failed` | `rustjunosmcp` error detail | Open; the load order is in [#88](https://github.com/mechubsec/mecfeedmcp/pull/88) |
| Neither firewall sent a conditional request: every fetch was a 200 with the full body | behaviour | Noted in [reference](reference.md) |
| A refused plan says only `feed change was not admitted`, not which entry or rule | `mecfeedmcp` | [#91](https://github.com/mechubsec/mecfeedmcp/pull/91) |

## Repeat the run

Use a disposable or lab firewall. Record its configuration first. `SERVE` below is the address firewalls use for `mecfeed-serve`; its certificate must name it.

1. **Feed host.** Install the [LXC package](operations.md), configure `feed.json` with a `misp` block and an `allow_cidrs` entry to test a refusal, mint `planner` and `approver` tokens, and give `mecfeed-serve` a certificate from a lab CA, a client list and `--allow-cidr` for each firewall.
2. **MISP.** Start misp-docker with `NGINX_HTTPS_PORT=127.0.0.1:443`, add an event with public, unused addresses (private and documentation ranges are refused) and a read-only authentication key.
3. **Publish version 1.** `list_indicators`, `plan_feed_change`, `get_feed_change` and `approve_feed_change` (approver), `apply_feed_change` (planner).
4. **SRX.** Follow [SRX Basic](operations.md#client-authentication). With `update-interval 60` the run does not wait long.
5. **PAN-OS.** Import the CA certificate (`type=import&category=certificate`), then in one change set add a certificate profile, an `external-list` entry per feed with `<recurring><five-minute/></recurring>`, and rules that use them: PAN-OS fetches only a list that a policy refers to. Use a `deny` rule for the address and prefix lists and an anti-spyware profile (`botnet-domains/lists`) for the domain list. Commit, then set the list's `<auth>` on the firewall and commit again. With `rustpanosmcp` 0.19.3, each allowed XPath root must already exist, so this run allowed `/config/shared` and the whole `vsys1`.
6. **Check.** Serve's [access log](operations.md#access-log) shows the version each client got. Compare `get_panos_feed_status` `content_etag` with serve's `ETag`, and `show security dynamic-address` on the SRX.
7. **New version and rollback.** Publish another indicator, wait for both firewalls, then `rollback_feed` to version 1, approve, apply and wait again.
8. **Clean up.** On the SRX delete the `feed-server`, `address-name`, SSL profile and CA profile you added and clear the loaded CA certificate. On PAN-OS remove the rules, lists, profiles and certificate. Destroy the disposable guests.
