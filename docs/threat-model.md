# Threat model: mecfeed-serve

`mecfeed-serve` is the server firewalls pull feeds from. What it serves decides
what they block. This document covers that server and its two inputs: requests
from the network, and snapshots written by the MCP server. It does not cover the
MCP server's own API, approval flow or threat-intelligence sources.

## What we protect

| Asset | Why it matters |
|---|---|
| The content of a feed | A removed entry unblocks an attacker. An added one blocks something real. |
| Availability | Firewalls can only pick up new entries while the server answers. |
| Who reads a feed | A feed shows what the operator blocks, and so what they missed. |
| Keys and passwords | The TLS key, client passwords and the snapshot signing key. |
| The access log | It shows which version each firewall got, and who was refused. |

## Trust boundaries

```text
 firewalls and anyone else on the network
        |  (1) TLS, HTTP/1.1
        v
  mecfeed-serve  <--(3)--  files owned by root: TLS key, clients.json,
        ^                  feed.json, trusted public key, client CA
        |  (2) snapshot directory, read-only
  MCP server (holds the signing key)
```

1. **Network.** Nothing a client sends is trusted, even after it logs in.
2. **Snapshot directory.** The MCP server writes it and it may be copied from
   another host. Both programs require a valid signature on the newest version. It
   covers every older version too, because each digest includes the one before.
3. **Local configuration.** Trusted. Whoever can edit these files controls the server.

## Attackers

- **N1:** a host outside `--allow-cidr`.
- **N2:** a host inside `--allow-cidr` without a login. The main case.
- **N3:** a listed firewall, or someone holding its password or certificate.
- **N4:** someone on the network path between a firewall and the server.
- **D:** someone who can write the snapshot directory but does not have the signing
  key. With the packaged file modes only root and the MCP server's own user can.
  Shared storage, a restored backup or a copied directory can make it possible.
- **H:** someone who runs code as the `mecfeed-serve` user.

Root on the host, and a stolen signing key, are out of scope: either one is full control.

## Threats and controls

Names in `code` are tests, unless they are clearly flags or paths.

### Reading a feed without permission

| Threat | Control | Checked by |
|---|---|---|
| N1 connects | Dropped before TLS. Only loopback is allowed by default. | `a_peer_outside_the_allowlist_is_dropped_before_tls_and_takes_no_slot`; the default by reading |
| N2 asks for a feed | Basic password or pinned client certificate. Each client has its own list of feeds. | `feeds_need_a_listed_client_and_unknown_paths_do_not_leak`, `path_variants_never_serve_without_credentials`, fuzzing |
| N3 asks for a feed it is not listed for | 403 | `basic_and_certificate_clients_are_authorized_per_feed`, fuzzing |
| N2 uses another certificate from the same CA | The exact certificate is pinned; the CA alone is not enough. | `a_ca_signed_but_unlisted_certificate_is_401` |
| N2 guesses passwords | Generated passwords have 128 random bits. 60 requests a minute per address after a burst of 60, failures included. | `failed_logins_and_unknown_paths_count_toward_the_rate` |
| N2 learns which feeds or clients exist | The 401 is the same whether or not the feed exists, and does not say what was wrong. Password hashes are compared in constant time, also for unknown names. | `feeds_need_a_listed_client_and_unknown_paths_do_not_leak`, fuzzing; timing by reading |
| N4 reads or changes traffic | TLS 1.2 or 1.3 only. There is no plaintext mode. | by construction |

### Serving wrong content

| Threat | Control | Checked by |
|---|---|---|
| D changes a version, old or new, or adds one | The newest version needs an Ed25519 signature from a trusted key, and it covers the whole history. Otherwise `mecfeed-serve` answers 503 or keeps the set it has already verified, and the MCP server does not start. The MCP server checks at startup and before each publish. | `tampered_snapshot_fails_closed`, `signature_by_an_untrusted_key_fails_closed`, `signature_copied_from_another_version_fails_closed`, `a_changed_older_version_is_refused` (both programs), `a_changed_latest_version_with_matching_digests_is_refused`, `a_publish_is_refused_while_the_stored_set_differs` |
| D changes a stored entry without changing its digest | Stored values must be in their one normal form and sources a single word, so entries cannot be merged or split under the same digest. | `a_row_merged_into_another_is_refused` (core and both programs), `a_stored_row_that_is_not_accepted_is_refused` |
| D puts an older signed version back | The MCP server records the last version it published, outside the snapshot directory, and does not start when the set lacks it. `mecfeed-serve` refuses to go back while it runs, **but not after a restart:** see R3. | `a_set_older_than_the_record_is_refused`, `a_set_with_another_history_is_refused`, `a_lower_or_removed_current_is_not_served_after_a_verified_set`, `a_higher_set_must_contain_the_verified_version` |
| D uses symlinks or FIFOs to redirect or hang either program | Files must be regular and are opened without following links or blocking. | `symlinked_snapshot_fails_closed`, `fifo_current_is_rejected_without_blocking`, `a_symlinked_snapshot_file_is_refused`, `a_fifo_snapshot_file_is_refused_without_blocking` |
| A signed snapshot holds a reserved range or an allowlisted value | Every entry is checked again on each render; a bad one is a 503. | `forged_reserved_indicator_cannot_be_rendered`, `operator_allowlisted_value_in_a_published_version_fails_closed` |
| An entry outlives its expiry | Expired entries are left out on each request. | `expired_entries_are_omitted_but_live_ones_are_served` |
| Anyone writes through the server | GET and HEAD only, no write path. systemd mounts the snapshots read-only. | `post_is_405_and_disallowed_peer_is_403` |

### Taking the server down

| Threat | Control | Checked by |
|---|---|---|
| N2 opens many connections | 128 in total and 16 per address (IPv6: per /64) | `the_total_cap_drops_the_next_connection_and_frees_on_close`, `the_per_address_cap_drops_the_next_connection_and_frees_on_close` |
| N2 burns CPU with TLS handshakes | 60 new connections a minute per address after a burst of 60, refused before TLS | `a_reconnecting_client_is_dropped_before_tls_once_its_budget_is_spent` |
| N2 sends slowly or not at all | 10 seconds for the handshake and for headers. A blocked download must take 32 KiB a minute. | `a_silent_client_is_closed_at_the_header_timeout`, `a_stalled_download_is_closed`; the handshake timeout by reading |
| N2 sends huge or malformed requests | 16 KiB of headers. Bodies are not read. HTTP/1.1 only. | `oversized_headers_get_431`, `http2_is_refused`, fuzzing |
| Many addresses fill the server's memory | Every per-address table has a fixed maximum, 4,096 entries or fewer | `the_bucket_map_evicts_the_least_recently_used_at_its_cap`, `a_minute_takes_a_fixed_number_of_refusal_lines_and_one_summary` |
| D deletes or breaks the snapshots | **Not prevented.** A running `mecfeed-serve` keeps serving the set it verified until `current` changes, then answers 503. After a restart it answers 404 if everything is gone, else 503. The MCP server does not start, and one that is running refuses to publish. | `tampered_snapshot_fails_closed`, `a_lower_or_removed_current_is_not_served_after_a_verified_set`, `an_emptied_directory_is_refused_while_the_record_remains` |
| D plants a huge file | `snapshot.json` may have 64 MiB and `current` 32 bytes. **Many large files are not prevented:** see R5. | `a_snapshot_over_the_size_cap_is_refused`, `a_current_file_over_the_size_cap_is_refused` |
| A set that does not verify is loaded over and over | One load at a time. A failed one is repeated after 5 seconds, or at once when `current` changes. | `a_failed_load_waits_before_it_is_repeated`, `a_changed_current_is_loaded_at_once`, `a_dropped_request_leaves_its_load_holding_the_lock` |
| A bad certificate on reload | The old one stays in use and an error is logged. | `sighup_keeps_the_old_pair_when_the_new_files_are_unusable` |

### Hiding or faking activity

| Threat | Control | Checked by |
|---|---|---|
| N2 forges log lines | No text from the request is logged at `info`, only fixed words, listed names, digests and addresses. `RUST_LOG=trace` also shows library output, such as the TLS server name a client asked for. | `secrets_unlisted_names_and_raw_paths_are_never_logged`, fuzzing |
| Passwords leak into the log | Same rule. | same test |
| D forges log lines | Error text is escaped and at most 512 characters long. | `a_refused_snapshot_writes_one_bounded_error_line` |
| N1 or N2 fills the log with refused connections | One line a minute for each address and reason, and 256 a minute in total. Hosts outside `--allow-cidr` have a separate 256. See R11. | `note_logs_once_per_minute_per_address_and_reason`, `a_minute_takes_a_fixed_number_of_refusal_lines_and_one_summary`, `refusals_from_outside_the_allowed_ranges_have_their_own_places` |
| A narrow `RUST_LOG` hides requests | The log file ignores it. | `the_audit_file_ignores_rust_log_and_is_reopened_on_sighup` |

### After the server is taken over (H)

The packaged unit runs as its own user with no capabilities and a system-call
filter. The file system is read-only except its log directory and a private
`/tmp`. With the packaged file modes it cannot read the signing key. It can still:

- send any list to the firewalls (R1)
- read the TLS key and the client password hashes
- change or erase its own access log, and write false lines to the journal
- connect out. The unit blocks only link-local and cloud metadata addresses, and
  in an unprivileged LXC not even those.

**Containers get none of the unit's restrictions.** Run them with `--read-only`,
`--cap-drop=ALL` and `--security-opt no-new-privileges`, and mount the snapshots `:ro`.
Both images use uid 65532, so never mount the MCP server's state directory into
the `mecfeed-serve` container: it could read the signing key.

## Remaining risks

No weakness in the code is known that is not listed here. The owner has accepted
every risk below for 0.1.0 except R7, which will be decided after the firewall
behaviour tests under [Not yet known](#not-yet-known).

- **R1. Whoever controls the server controls the feeds (H).** Firewalls check
  the TLS certificate, not the snapshot signature. An attacker with the TLS key or
  code running in the server can send any list, including an empty one.
- **R2. A running MCP server notices changed files only when it publishes (D).** Until
  then its read tools show the set it holds in memory. A change made while a publish
  is being written is found at the next publish or restart.
- **R3. After a restart, `mecfeed-serve` accepts an older signed version (D).** It
  keeps no state on disk. Recently added entries disappear, and removed ones that
  have not expired come back, until someone notices the lower `version` in the access
  log. The MCP server accepts an older set only when its record is missing, or out of
  date because writing it failed, which is logged as an error.
- **R4. A signature does not prove that a publish finished (D).** The MCP server signs
  an approved version just before it makes it current. If that last step fails, D can
  keep a copy and make the version current later, as long as no other version has
  taken its number. Both programs accept it.
- **R5. There is no limit for the whole history (D).** Every version is read before the
  signature is checked, so many large files can use up the memory. The packaged
  `mecfeed-serve` unit stops at 2 GB (`MemoryMax`). systemd then starts it again, which
  also opens R3. The MCP server's unit and both containers have no memory limit. A
  history that keeps growing in normal use would reach 2 GB one day as well.
- **R6. Eight addresses inside `--allow-cidr` can use all 128 connections** and keep
  firewalls out. One machine can hold eight addresses. Keep the allowed ranges
  narrow.
- **R7. A feed can empty itself.** If publishing stops, entries expire and the
  feed shrinks to nothing within 30 days, with status 200. An interrupted
  publish stops later ones until someone repairs it. A stored set that does not verify
  stops the MCP server from starting. Watch the publishing side.
- **R8. The host clock decides expiry.** A clock set ahead removes entries early. A
  clock set back keeps them too long. An expired server certificate stops
  the feeds for every firewall that checks it.
- **R9. An operator can store a weak password.** Only the hash is in
  `clients.json`, it is a fast hash, and the server cannot judge the password
  behind it. Use `--generate-basic-password`.
- **R10. Some changes need a restart:** removing a client or changing its password,
  removing a trusted signing key, and editing `feed.json`. There is no
  certificate revocation list; removing the pin is the way to revoke.
- **R11. The log limit can hide a refusal.** When 256 addresses and reasons have
  used up a minute, later refusals get no line of their own, only one that says so
  (`log-limit`). Answers other than 429 are not affected.
- **R12. Behind a proxy or NAT, all clients look like one address.** The allowed
  range and the limits then apply to the proxy. The server ignores
  `X-Forwarded-For`.
- **R13. Many allowed addresses can fill the disk (N2).** Every answered request writes a
  line, 401s included, limited only per address. Rotation by size happens only when
  logrotate runs, daily by default. Once the disk is full, lines are missing from the
  log file without a warning. With more than 4,096 addresses at once the per-address
  rates also get weaker, because the oldest are forgotten.
- **R14. Failed TLS handshakes and requests that are not valid HTTP are not logged.**
- **R15. `--allow-anonymous-feeds` removes every login.** Anyone in the allowed
  range can read every feed. The server logs a warning at startup.

## The operator must

- Make each firewall verify the server's certificate. Without that, N4 can read the
  Basic password and send any list.
- Keep `--allow-cidr` to the firewalls themselves.
- Keep the snapshot directory writable only by the MCP server. When it is copied
  to another host, protect the copy the same way.
- Keep the host clock correct.

## Not yet known

How PAN-OS and Junos react to a 404, a 503, a 429, a dropped connection or an
empty list has not been tested. Whether they keep the last good list decides how
bad R6, R7 and an attack by D are.

## Fuzzing

`fuzz/` sends generated requests through the real router and checks the rules above
marked "fuzzing", not only that nothing crashes. See
[`fuzz/README.md`](../fuzz/README.md). It does not cover TLS (`rustls`) or HTTP parsing
(`hyper`).
