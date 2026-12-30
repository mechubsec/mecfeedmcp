# Fuzzing mecfeed-serve

One coverage-guided target, `request`: a parsed request through the real router,
over a signed snapshot, with one Basic client (`fw1`) and one certificate client
(`srx1`). The harness is `crates/mecfeed-serve/src/fuzz.rs`.

Needs nightly and cargo-fuzz, so CI does not build this directory. `cargo test`
replays `fuzz/seeds/request` through the same code.

```bash
mkdir -p fuzz/corpus/request
cargo +nightly fuzz run request fuzz/corpus/request fuzz/seeds/request -- \
  -max_total_time=300 -timeout=5 -rss_limit_mb=2048 -dict=fuzz/fuzz_targets/request.dict
```

The first directory collects new inputs. Without nightly, see the stable
fallback in `mecmcp/fuzz/README.md`. Each process leaves one small snapshot
directory in `TMPDIR`.

## Input

A flags byte, then `METHOD target`, then `Name: value` lines. The flags are
written as a digit: `0` no certificate, `1` pinned, `2` unknown; add 4 for an
address the CIDR list refuses.

## What it checks

- The status equals what the harness's own model of routing, authentication and
  `If-None-Match` expects, and is never 5xx.
- A feed is served only to a client listed for it, and the body and `ETag` are
  that feed's. No other response has an `ETag`, `Cache-Control` or a body, except
  axum's fixed text on a 400 (a path parameter that is not UTF-8).
- A 401 has `WWW-Authenticate` and is the same whether or not the feed exists.
- The log gets one audit line (none for a healthy `/healthz`) whose values all
  come from fixed sets. Known quirk, allowed: a `HEAD` answered 400 logs the
  length of the body that was dropped.

## What it does not cover

hyper's HTTP/1 parser, TLS and certificate verification, connection and rate
limits, snapshot loading of bad or changing data, expiry, and
`--allow-anonymous-feeds`.
