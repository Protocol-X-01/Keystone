# Keystone v1.0.0 — Rampart × Lantern

This note records the v1.0.0 release, published as CITADEL. Unified ransomware defense with sinkhole containment and a benign locksmith restore test.

## Rampart × Lantern

- [`bastion/`](https://github.com/Protocol-X-01/Keystone/tree/main/bastion) — full Rampart v1.2.1 tree, published then as BASTION (blueprint, detections, enterprise layer, playbooks, mock-attack harness)
- Lantern integration — referenced edge deception gateway (`~/MIRAGE`), published then as MIRAGE. Sentinel Go tests run as an integration check when present

## The locksmith test (`locksmith.py`)

Benign loopback-only simulation — dummy files, imitation lock (scramble+rename in `/tmp` sandbox), synthetic telemetry. This locksmith simulation uses no malware.

| Scenario | Verdict |
|---|---|
| `early` | Sinkhole/tarpit stops C2 beacons — **CONTAINED**, estate intact |
| `late` | Too late for sinkhole: imitation lock applied, detections fire, locksmith restore from immutable snapshot — **RECOVERED**, all hashes match, no key, no payment |
| `mirage` | Sentinel Go tests — **PASS** (skips cleanly when Lantern is absent) |

Run: `python3 locksmith.py` | `--scenario early\|late\|combined` | `--skip-mirage`

## C2 cable-cutter doctrine

Sinkhole + tarpit at protocol-agnostic layers (DNS RPZ, egress proxy, SNI redirect, TCP stall). Infected hosts phone you; you log cohorts; attacker gets silence. No trojan source required. Operate a tasking fake C2 only under law-enforcement authority — enterprises log, stall, isolate, refer.

## Artifact verification

| File | SHA-256 |
|---|---|
| citadel-v1.0.0.tar.gz | `5ade0e8fc6f1dc13523365461ef6472a2a7df503bc78f86e585419e9d28c2a4e` |

Verify: `sha256sum -c citadel-v1.0.0.tar.gz.sha256`

## License

The v1.0.0 archive carries the license supplied with that release. The [current source terms](LICENSE) apply to the current source.
