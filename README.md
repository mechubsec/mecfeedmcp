<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">mecfeedmcp</h1>

<p align="center">
  <a href="CHANGELOG.md"><img alt="mecfeedmcp version" src="https://img.shields.io/badge/mecfeedmcp-unreleased-BA3909"></a>
  <a href="https://github.com/mechubsec/mecfeedmcp/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mechubsec/mecfeedmcp/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-393834.svg"></a>
</p>

An MCP server for threat-intel block feeds: an agent proposes indicators, deterministic checks filter them, a human approves, and firewalls pull the published list over HTTPS. **Under construction, not usable in production:** there is no release, abuse limits and the security review are not done, so do not deploy it. Its status is [planned](https://github.com/mechubsec/mecmcp/blob/main/docs/reference.md#servers-built-on-mecmcp).

## How to install

### Manual

There is no release or image to download, so you build from the current source, to try it on one computer only. You need Linux, git, Rust 1.89 or newer and a C compiler.

```bash
cargo install --locked --git https://github.com/mechubsec/mecfeedmcp mecfeedmcp mecfeed-serve
mecfeedmcp --version
mecfeed-serve --version
```

### With an AI agent

Paste this into your AI coding agent:

```text
Install mecfeedmcp from https://github.com/mechubsec/mecfeedmcp on this computer for a local trial.
It has no release and is not ready for production; tell me that first.
It needs Linux, git, Rust 1.89 or newer and a C compiler. Ask me before you install any of these.
Run "cargo install --locked --git https://github.com/mechubsec/mecfeedmcp mecfeedmcp mecfeed-serve",
then check it with "mecfeedmcp --version" and "mecfeed-serve --version".
Never ask me to paste a password, token or private key, and never turn off TLS checks.
Stop and get my approval before you start a server, connect to MISP or a firewall,
or plan, approve, publish or roll back a feed.
```

## How to use

A local trial, in an empty directory. It also needs `openssl` and `curl`.

```bash
umask 077
mkdir snapshots
cat > feed.json <<EOF
{"version": 1, "tenant": "lab",
 "changeset_state_file": "$PWD/changeset-state.json",
 "snapshot_dir": "$PWD/snapshots"}
EOF
mecfeedmcp --snapshot-signing-key-file "$PWD/signing.key" --init-snapshot-signing-key > signing.pub
mecfeedmcp -f feed.json token add --tokens-file "$PWD/tokens.json" --name planner --devices '*' \
  --tools get_feed_change,plan_feed_change,apply_feed_change,rollback_feed --actor-type agent > planner.token
mecfeedmcp -f feed.json token add --tokens-file "$PWD/tokens.json" --name approver --devices '*' \
  --tools get_feed_change,approve_feed_change --actor-type human > approver.token
```

Start the MCP server, then give an MCP client the address `http://127.0.0.1:30040/mcp` and one of the tokens as its bearer token:

```bash
mecfeedmcp -f feed.json -t streamable-http -p 30040 --tokens-file "$PWD/tokens.json" \
  --snapshot-signing-key-file "$PWD/signing.key"
```

In a second terminal in the same directory, make a test certificate and one feed client, then start the feed server:

```bash
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
  -keyout tls.key -out tls.crt
mecfeed-serve --generate-basic-password > lab.password 2> lab.hash
printf '{"version":1,"clients":[{"name":"lab","basic_sha256":"%s","feeds":["panos-edl/address"]}]}\n' \
  "$(cut -d' ' -f2 lab.hash)" > clients.json
mecfeed-serve --tls-cert tls.crt --tls-key tls.key --feed-config feed.json --snapshot-dir snapshots \
  --trusted-snapshot-key signing.pub --clients-file clients.json
```

The planner calls `plan_feed_change`, the approver reads `get_feed_change` and calls `approve_feed_change`, then the planner calls `apply_feed_change`. A third terminal in that directory can now pull the feed. Type the password from `lab.password` when curl asks:

```bash
curl --cacert tls.crt -u lab https://localhost:8443/feeds/panos-edl/address
```

| Tool | What it does |
|------|--------------|
| `get_feed`, `get_feed_history` | Read published versions |
| `list_indicators`, `search_indicators` | Read indicators from MISP, if `feed.json` names one |
| `plan_feed_change` | Check new entries and store the change; publishes nothing |
| `get_feed_change` | Show the approver what would change |
| `approve_feed_change` | Approve it; needs a human token other than the planner's |
| `apply_feed_change` | Publish the approved change |
| `rollback_feed` | Plan a republish of an earlier version, approved and applied the same way |

A change adds entries to the current feed. Private and reserved addresses, including documentation ranges such as `192.0.2.0/24`, are refused. Over stdio (the default transport) only the read tools work, because publishing needs a token.

The [reference](docs/reference.md) covers the feed configuration, feed formats, admission rules and security design. [Operations](docs/operations.md) covers containers, key rotation and firewall client setup.

## Version history

Versions and the features added in each one are in [CHANGELOG.md](CHANGELOG.md).

---

> **Unofficial / community project.** This is an independent project. It is not affiliated with, endorsed by, sponsored by or supported by Palo Alto Networks, Hewlett Packard Enterprise, Juniper Networks, Fortinet, Deciso (OPNsense) or MISP. Product names and trademarks belong to their owners and are used only to say what this software works with. For product support and licensing, contact the vendor.

<p align="center"><sub>a mechub project · <a href="https://github.com/mechubsec">github.com/mechubsec</a></sub></p>
