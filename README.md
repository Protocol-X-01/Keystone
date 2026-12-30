# Keystone

![Keystone](assets/keystone-hero.jpg)

![The keystone holds the record. The live path does not pass through it.](assets/keystone-record.jpg)

The keystone is the record. Once it is set, an attack cannot rewrite it. The retained copy is locked. Live reads and writes stay on the path beside it.

**Keystone** is the public name of this work. It was published as CITADEL. Downloaded tools read `KEYSTONE_*` environment variables first and still accept the previous `CITADEL_*` names.

**Keystone** unifies two Protocol-X defenses into one testable system:

- **[Rampart](https://github.com/Protocol-X-01/Rampart)** (`bastion/` here, published as BASTION) — the ransomware shield program: blueprint, detection pack, enterprise governance, audit kit, and playbooks.
- **[Lantern](https://github.com/Protocol-X-01/Lantern)** (published as MIRAGE) — the deception edge: deterministic Sentinel scoring that diverts suspicious traffic to the synthetic Labyrinth decoy.

Keystone adds the missing link between them: **C2 containment at the egress/deception layer** and **hash-verified immutable recovery** when ransomware pressure bypasses the perimeter.

## Download

GitHub Releases include archives for Linux amd64, Linux arm64, Windows amd64, macOS arm64, and macOS amd64. Each archive contains `keystone-vault` and `keystone-locksmith`.

https://github.com/Protocol-X-01/Keystone/releases

## Quickstart (install, verify, and run)

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python3 worm_vault.py --self-test
python3 ingest.py --self-test
python3 locksmith.py
```

To point `worm_vault.py` at a live WORM backend, pick a provider and set its credentials:

```sh
# Provider: s3 (default) | azure | gcs | local
export KEYSTONE_WORM_PROVIDER="s3"

# --- S3-compatible (AWS S3, MinIO, Ceph RGW, Wasabi, Backblaze B2, StorageGRID) ---
export KEYSTONE_S3_BUCKET="your-worm-bucket"
export KEYSTONE_S3_ENDPOINT="https://minio.example.internal:9000"   # omit for AWS S3
# S3 default is COMPLIANCE. GOVERNANCE is bypassable by s3:BypassGovernanceRetention
# and is refused unless KEYSTONE_WORM_ALLOW_GOVERNANCE=1 (lab only).
# Azure and GCS do not accept COMPLIANCE. Set LOCKED for those providers.
# UNLOCKED is refused unless KEYSTONE_WORM_ALLOW_UNLOCKED=1 (lab only).
export KEYSTONE_WORM_MODE="COMPLIANCE"

# --- Azure Blob (immutable storage, Locked mode) ---
# export KEYSTONE_WORM_PROVIDER="azure"
# export KEYSTONE_AZURE_CONTAINER="your-container"
# export KEYSTONE_AZURE_CONNECTION_STRING="DefaultEndpointsProtocol=https;..."
# export KEYSTONE_WORM_MODE="LOCKED"
# Container requirement: create the container with version-level immutability
# support ("Enable version-level immutability support" in the portal, or ARM
# properties.immutableStorageWithVersioning.enabled=true). Existing containers
# need the one-way object-level WORM migration first. Blob versioning must be
# enabled on the account. Note: policies take up to 35 s to activate after
# upload; writes inside that window are not yet protected.

# --- Google Cloud Storage (Object Retention, Locked mode) ---
# export KEYSTONE_WORM_PROVIDER="gcs"
# export KEYSTONE_GCS_BUCKET="your-bucket"
# export KEYSTONE_GCS_PROJECT_ID="your-project"
# Bucket requirement: object retention can only be enabled at bucket creation
# time (gcloud storage buckets create --object-retention=enabled, or JSON
# objectRetention.mode="Enabled"); enable object versioning too so pinned
# generation restores survive overwrites. Buckets also need an active
# billing account on the project.
# export KEYSTONE_WORM_MODE="LOCKED"

# --- Local filesystem (NOT real WORM; workflow testing only) ---
# export KEYSTONE_WORM_PROVIDER="local"
# export KEYSTONE_LOCAL_ROOT="/mnt/backup-vault"

export KEYSTONE_WORM_RETAIN_DAYS="30"
# Signs snapshot manifests so a restore can reject forged metadata. Keep this
# secret safe and available at restore time; backup/restore refuse to run without it.
export KEYSTONE_WORM_MANIFEST_KEY="$(openssl rand -hex 32)"
python3 worm_vault.py verify-bucket
python3 worm_vault.py backup --source /path/to/data --prefix snapshot-2026-12-20
python3 worm_vault.py restore --prefix snapshot-2026-12-20 --dest /path/to/restore
```

Case bytes and evidence packs use the same signed manifest, pinned versions, and monotonic epoch as backups:

```sh
python3 ingest.py --host host.jsonl --identity identity.jsonl --network dns.jsonl --pack ./evidence-pack --detect
python3 worm_vault.py retain-evidence --source ./evidence-pack --prefix evidence-2026-12-28
python3 worm_vault.py retain-case --source ./case-bytes --prefix case-2026-12-28
python3 worm_vault.py restore --prefix evidence-2026-12-28 --dest ./evidence-restore --kind evidence-pack
python3 worm_vault.py restore --prefix case-2026-12-28 --dest ./case-restore --kind case
```

Retention of those bytes does not reconstruct the incident and does not locate an attacker.

### WORM provider compatibility

| Provider | Immutability mechanism | Env vars | Production-ready |
|---|---|---|---|
| `s3` | S3 Object Lock. CLI default is `COMPLIANCE`. `GOVERNANCE` requires `KEYSTONE_WORM_ALLOW_GOVERNANCE=1` and is not the ransomware setting. The client sends `AWS_SESSION_TOKEN` when the access key is set, and it uses path-style addressing | `KEYSTONE_S3_BUCKET`, `KEYSTONE_S3_ENDPOINT`, `KEYSTONE_WORM_MODE` | ✓ AWS S3, MinIO, Ceph RGW, Wasabi, Backblaze B2, NetApp StorageGRID, IDrive e2, and OVHcloud Object Storage on a region endpoint (`https://s3.<region>.io.cloud.ovh.net`) when Object Lock is enabled at bucket creation and the backup principal cannot strip retention. OVHcloud Local Zones do not support object retention |
| `azure` | Blob Immutability Policy (`Locked`/`Unlocked`) per version, time-based retention | `KEYSTONE_AZURE_CONTAINER`, `KEYSTONE_AZURE_CONNECTION_STRING` | ✓ Azure Blob Storage with version-level immutability support enabled on the container (create-time flag or object-level WORM migration) and blob versioning on the account |
| `gcs` | Object Retention (`Locked`), retain-until date | `KEYSTONE_GCS_BUCKET`, `KEYSTONE_GCS_PROJECT_ID` | ✓ Google Cloud Storage bucket created with object retention enabled (create-time only) and object versioning; project billing active |
| `local` | `chmod 0444` only — **NOT real WORM**, root or the file owner can bypass | `KEYSTONE_LOCAL_ROOT` | ✗ workflow testing only |

All providers share the same HMAC-signed manifest workflow: restores re-verify the lock, authenticate the manifest signature, and SHA-256 verify every file before writing. Forged manifests, wrong keys, and lock-disabled buckets fail closed.

### Version-pinned restore (shadow-attack defense)

Verified against live AWS S3 Object Lock: a retained version cannot be deleted or modified, but any principal with plain write access (`s3:PutObject`) can **shadow** it — stack a new, unretained version (or a delete marker) on top so the latest read returns attacker data. Per-object locks alone do not stop this; restore availability would break even though the authentic data survives underneath.

Live-verified against Azure Blob Storage (December 2026): version-level immutability has the same shape. A `Locked` per-version policy rejects version deletes and policy deletes once active (activation takes up to 35 s), but an overwrite still creates a new shadow version on top (the shadow inherits the container's default retention, so it is delete-protected but becomes the latest read). Version-pinned restores returned authentic data through both data-shadow and manifest-shadow attacks, 7/7 files SHA-256 verified, and wrong HMAC keys failed closed.

Live-verified against Backblaze B2 File Lock (December 2026) through the `s3` provider with a B2 S3-compatible endpoint: Object Lock is enabled at bucket create time (the console calls it compliance-only, yet the S3 API also accepted `GOVERNANCE` retentions). Shadow overwrites stacked new versions exactly as on AWS; version-pinned restores returned authentic data through data-shadow and manifest-shadow attacks (7/7 SHA-256 verified), pinned version deletes were rejected while retained, compliance retentions ignored the governance bypass header, and deletes succeeded after expiry. Note: B2 validates the `x-amz-checksum-sha256` header strictly and closes the connection on invalid values instead of returning a clean 4xx.

Live-verified against Wasabi (US East 1) and IDrive e2 (US West 2) in December 2026 through the `s3` provider. On each service, Object Lock verification passed, the signed manifest recorded nine version IDs, and Keystone restored all seven files with matching SHA-256 checksums, including when newer versions were present. Both services rejected deletion of retained versions and permitted deletion after expiry. Restore also rejected a mismatched manifest key.

Keystone defends in depth:

1. **Pinned versions.** `upload_snapshot` records each object's backend version id (S3 VersionId, GCS generation, Azure blob version) inside the signed manifest. Restores read those versions, so a newer shadow object or a delete marker is not the restored byte stream.
2. **Epoch, not "latest verifies".** New backups write manifest v3. The document binds `epoch`, `prefix`, and `store`. The signature is HMAC-SHA256 over `citadel/manifest/v3\n` plus the canonical JSON, not over the raw body alone. Restore collects every version whose signature still verifies and keeps only the highest epoch. Two different payloads at that epoch fail closed. Republishing an older authentic manifest as the latest object does not roll the snapshot back. A v2 manifest (HMAC over the raw body, no epoch) still restores when it is the only distinct authentic payload, so an existing good snapshot is not stranded. Two distinct authentic v2 payloads fail closed. Take a new backup. That new backup is v3.
3. **Retention re-verification.** The chosen manifest version and every pinned file version are checked again at restore when a version id exists. If this vault is in `COMPLIANCE`, a `GOVERNANCE` retention fails closed. If Azure or GCS is in `LOCKED`, an unlocked retention fails closed. When two copies of the same bytes exist, restore uses the copy that still has retention.
4. **Staged restore.** Files are written into a hidden sibling directory. The destination is renamed aside and the staging directory takes its place only after every object verifies and the counts match. A hash, network, or lock failure leaves the previous destination in place and removes the staging directory.

The local self-test covers the shadow attack (tampered latest version, delete marker, garbage manifest), a republished older manifest, and a destination that already holds files. Manifest v3 was live-checked on 25 December 2026 with a one-day retention and a republished older manifest plus a garbage manifest. AWS `keystone-lab-worm-625ccc` (account `121754142319`, `us-east-1`, `COMPLIANCE`) restored epoch 2. Root delete was denied by Object Lock, and a lab role with an explicit deny could not call `s3:BypassGovernanceRetention`. Azure storage account `kslabd10443` in `uksouth`, container `lab`, version-level immutability, mode `LOCKED`, restored epoch 2. The storage account key could not delete the locked versions. A raw overwrite on Azure does not inherit a lock, so those shadow versions have no policy. The retained authentic versions remain. Backblaze B2 bucket `keystone-lab-b2-5618c1` on `s3.us-east-005.backblazeb2.com`, `COMPLIANCE`, restored epoch 2. Delete and the governance-bypass header were both `AccessDenied`. These lab objects stay until about 2026-12-26T14:38Z. Wasabi, IDrive e2, and OVHcloud were not called in this run. GCS was unavailable. Harden an S3 bucket by denying `s3:PutObject` and `s3:DeleteObject` to everyone but the backup role, denying `s3:BypassGovernanceRetention` to that role as well, and setting the bucket default retention to `COMPLIANCE`.

Note: if your AWS credentials come from the new `aws login` CLI flow, boto3 needs the CRT extra (`pip install "botocore[crt]"`); it is included via `boto3[crt]` in `requirements.txt`.

## Operator log ingest (`ingest.py`)

`ingest.py` reads operator-supplied host, identity, and network logs. The first version is a file ingest path: JSON Lines, JSON, or CSV exported from EDR, identity, DNS, proxy, or flow tools. It is not a live sensor and it does not collect from a customer estate by itself.

Detections run over the normalized records. Host rules look at process, service, and file events. Identity rules look at MFA-method changes, privileged role assignment, leftover sessions after a password reset, and token use after account disable. Network rules look at repeated connections to a destination name and at DNS query shape. A source IP, country, or file hash is preserved when the log contains it. None of those fields is a detection key, and none of them locates an attacker.

```sh
python3 ingest.py --logs-dir fixtures/operator-logs --detect --pack ./evidence-pack
python3 locksmith.py --logs-dir ./operator-exports
```

`--pack` writes `ingested.jsonl`, `sources.sha256.json`, `detections.json`, and `LIMITS.txt`. That directory is an evidence pack Keystone can retain with `retain-evidence`. Sample files under `fixtures/operator-logs/` are ingest fixtures, not live sensor output.

## The locksmith test (`locksmith.py`)

An isolated, zero-malware verification harness — dummy estate files, reversible imitation lock in `/tmp`, loopback beacons, and ingest of the host and network records those lab observations produce. Detections fire from ingested records. The harness does not inject synthetic EDR rows. Host techniques the lab does not observe stay silent unless `--logs-dir` supplies matching operator logs.

Recovery restores from the in-process S3 Object Lock snapshot. The local `chmod 0444` stand-in is not used as the recovery proof.

| Scenario | Story | Expected result |
|---|---|---|
| `early` | Beacons redirected to a sinkhole/tarpit (Rampart egress + Lantern-style edge). Attacker gets a stalled wall, never tasking. | **CONTAINED** — estate intact, nothing locked |
| `late` | Sinkhole bypassed: imitation lock applied, ransom marker dropped, observed host and network records ingested, then Object Lock restore. | **RECOVERED** — T1486 and T1071 fire from ingested lab records and 41/41 estate files restore with matching SHA-256 hashes (no key, no payment). |
| `combined` | Cable-cutter tarpit runs first (`stall`/`drip`/`drop`/`reset`); if beacons complete, execution escalates to imitation lock, ingested detection, and Object Lock recovery. | **CONTAINED** on tarpit hold or **RECOVERED** with full hash-verified restoration on bypass. |
| `worm` | In-process S3 Object Lock snapshot. The harness constructs `GOVERNANCE` directly so the lab server can run without the CLI opt-in. CLI backups default to `COMPLIANCE`. | **WORM-VERIFIED** — Object Lock blocks delete and overwrite (`403`) and `41/41` files restore cleanly. |
| `restore` | Timed restore drill from the in-process Object Lock snapshot after the imitation lock. | **RESTORE-VERIFIED** — signed manifest and retained versions recover every file. |
| Lantern unit checks | Runs the separate Lantern Sentinel Go tests when `~/Lantern` is present. | **PASS**, **FAIL**, or **SKIP** |

```sh
python3 locksmith.py            # early + late + combined + worm + restore + Lantern unit checks
python3 locksmith.py --scenario early
python3 locksmith.py --scenario late
python3 locksmith.py --scenario combined
python3 locksmith.py --scenario worm
python3 locksmith.py --scenario restore
```

The "locksmith" is deliberately *not* decryption: real ransomware keys are unrecoverable, so recovery follows Rampart §5 — restoring from an isolated immutable snapshot and verifying every file's SHA-256 digest. Restore evidence is the signed manifest and the retained object versions. A malware file hash is not the recovery proof.

## C2 cable-cutter doctrine (see `bastion/BLUEPRINT.md` §4/§6)

Sinkhole + tarpit at protocol-agnostic layers (DNS RPZ redirect, egress proxy, SNI redirect, TCP stall): infected hosts phone *you*, you log cohorts and fingerprints, the attacker gets silence and delay — no source code or protocol knowledge required. Operating a fake C2 that *tasks* real bots is law-enforcement territory and out of scope here; enterprises log, stall, isolate, and refer.

## Layout

- `bastion/` — the vendored Rampart tree (blueprint, detections, enterprise layer, playbooks, mock-attack harness). This Keystone change does not edit Rampart.
- `ingest.py` — operator-supplied host, identity, and network log ingest, detection over those records, and evidence-pack writing
- `locksmith.py` — the combined containment, ingest, and Object Lock recovery suite
- `worm_vault.py` — multi-provider WORM snapshot and verified restore (S3 Object Lock, Azure Blob immutability, GCS Object Retention, local filesystem). Manifest v3 is bound to an epoch, a prefix, a store, and a record kind (`backup`, `case`, or `evidence-pack`). Restore stages into a sibling directory and swaps only after every file verifies. The local provider is `chmod 0444` and is not WORM. See the compatibility matrix above.
- `fixtures/operator-logs/` — sample operator exports for the ingest path

## Assets

- [README banner (PNG)](assets/citadel-hero.png)
- [Original editable banner (SVG)](assets/citadel-banner.svg)

## Status

Lab-verified across `early` (`CONTAINED`), `late` (`RECOVERED` from ingested lab records and Object Lock restore), `combined`, `worm`, `restore`, ingest self-test, and case/evidence-pack retention on the in-process Object Lock server. Lantern Go unit checks still skip when Lantern is absent.

## Production acceptance limits

Keystone is a lab harness, a file ingest path, and a WORM backup client. It is not a customer protection environment and it is not a staffed SOC.

- Live sensors are still missing. `ingest.py` reads logs an operator already exported. It does not enroll hosts, subscribe to an identity provider, or watch DNS, proxy, VPN, email, or cloud audit in production.
- The locksmith tarpit is a loopback mock. Production containment still needs network tarpit or RPZ enforcement.
- Restore is tested against the in-process Object Lock server and against earlier live-lab notes for several object stores. A measured restore time on a customer estate is still open.
- The local `chmod 0444` provider is a workflow stand-in. It is not real WORM.
- Case and evidence-pack retention locks the bytes an operator supplies. Keystone does not build the MagnumAI case record, does not inventory leftover access on a live tenant, and does not witness the case chain.
- Detection and restore evidence prefer host identity, account/session artefacts, destination names, signed manifests, and retained object versions. A source IP, country, or file hash is preserved context. Those fields do not locate an attacker.
- This tree cannot promise that every evading attacker will be located. Location after a breach remains an investigative and legal process that needs preserved evidence, provider requests, and human referral.
- Production gates stay open: TLS edge, trusted proxies, tamper-evident operational logs, multi-tenant admission, independent review, retention policy, and a staffed response path.

Until those gates close, the honest offer from this repository is backup-restore design, operator-log ingest, lab containment checks, and WORM retention of backup, case, and evidence-pack bytes.

## Copyright

[![Copyright 2026 Protocol-X. Free to use. Read the license.](assets/copyright.png)](LICENSE)

Copyright 2026 Protocol-X. Keystone was previously published as CITADEL. The owner is unchanged.

You may use this project free of charge. Copying the code, modifying the project, redistributing it, sublicensing it, or selling copies requires prior written permission from Protocol-X. See the [license terms](LICENSE).
