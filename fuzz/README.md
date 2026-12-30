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

The harness has its own model of routing, authentication and `If-None-Match`,
and compares the whole answer with it:

- the status, which is never 5xx;
- the exact set of response headers and their values, and the body;
- every field of the one audit line (none for a healthy `/healthz`), apart from
  the value of `duration_ms`;
- a 401 is the same whether or not the feed exists;
- no event or span at any level holds the request's `Authorization` value or
  Basic password. Values under 8 bytes, and values that also occur in fixed text
  or elsewhere in the request, are not looked for.

## What it does not cover

hyper's HTTP/1 parser, TLS and certificate verification, connection and rate
limits, snapshot loading of bad or changing data, expiry,
`--allow-anonymous-feeds`, and whitespace around header values (trimmed before
the router, as hyper does). Traces are searched for the text as sent, not for
other encodings of it.
