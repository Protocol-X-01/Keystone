#!/usr/bin/env python3
"""Keystone locksmith test — Rampart x Lantern combined scenario, zero malware.

Three scenarios run against dummy files in separate temporary sandboxes:

  early   Sinkhole in time: C2 beacons are redirected to a loopback
          sinkhole/tarpit (Rampart egress + Lantern-style edge deception).
          Cable-cutter tarpit stalls the connection so the attacker gets
          silence, not tasking. The imitation lock is never applied,
          estate intact.  Verdict: CONTAINED.

  late    Too late for the sinkhole: beacons reach the mock "attacker"
          server, the imitation lock scrambles + renames the dummy files
          and drops a ransom marker. Observed host and network events are
          written as operator-style logs and ingested. Then the locksmith
          path restores from the pre-lock Object Lock snapshot (Rampart §5),
          and verifies hashes. Verdict: RECOVERED — no attacker key, no payment.

  combined  Single coordinated run: cable-cutter tarpit first (early
          phase). If beacons still get through (sinkhole bypassed), the
          imitation lock applies, ingested detections fire, then the
          locksmith restores from the Object Lock snapshot. Models the real
          doctrine: contain first, if containment fails, recover.

  worm    In-process S3 Object Lock snapshot, shadow overwrite, and restore.

  restore Timed restore drill from the in-process Object Lock snapshot.

The "lock" is a reversible byte scramble of dummy text files created by
this script, in the sandbox only. Real ransomware keys are NOT recoverable
this way; the locksmith method is backup restoration, exactly as in
production. The scramble exists only to prove destruction + restoration.

Detections in this harness read ingested host and network records written
from lab observations, plus any operator-supplied logs passed with --logs-dir.
They do not inject synthetic EDR rows. Host techniques that this lab does
not observe stay silent unless those operator logs contain matching records.

The in-process S3 Object Lock server is the tested immutable restore path
for this harness. The local chmod 0444 provider is not real WORM and is
not used as the recovery proof.

Optionally (when ~/Lantern is present) runs Lantern's Sentinel Go tests as
the edge-deception integration check; skips cleanly when Lantern is absent.

Usage: python3 locksmith.py [--scenario all|early|late|combined|worm|restore]
                            [--skip-lantern] [--logs-dir DIR]
"""

import argparse
import hashlib
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ingest import (
    evaluate,
    format_alert,
    ingest_paths,
    observed_host_file_event,
    observed_network_event,
    write_jsonl,
)
from worm_vault import LocalS3WormServer, S3WormProvider, WormVault, WormConfig, make_s3_client

LOCK_SUFFIX = ".keystone-locked"
MARKER = "LOCKED_BY_SIMULATION.txt"
CANARY = "KEYSTONE-CANARY-DO-NOT-ENCRYPT.txt"
KEY = 0x5A  # simulator-only; used to scramble/unscramble TEST dummies on purpose
hits = []   # loopback server observations
LAB_HOST = "lab-estate"
LAB_DEST = "loopback-sink.lab"
MANIFEST_KEY = b"citadel-worm-exercise-manifest-key-0123456789"

# Cable-cutter tarpit modes. Each makes C2 communication useless in a
# different way: stall, drip, drop, reset. The attacker never gets useful
# tasking back — only silence or garbage.
TARPIT_MODES = ("stall", "drip", "drop", "reset")


class MockServer(BaseHTTPRequestHandler):
    tarpit = False
    tarpit_mode = "stall"

    def _handle(self):
        started = time.time()
        contained = type(self).tarpit
        if contained:
            self._tarpit()
        else:
            length = int(self.headers.get("Content-Length", 0))
            if length:
                self.rfile.read(length)
        hits.append({"path": self.path, "method": self.command,
                     "delay_s": round(time.time() - started, 2),
                     "ts": datetime.now(timezone.utc).isoformat()})
        if contained:
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def _tarpit(self):
        mode = type(self).tarpit_mode
        if mode == "stall":
            # Stall: hold the connection open, send nothing useful.
            time.sleep(1.0)
        elif mode == "drip":
            # Drip: trickle a few bytes very slowly, never complete.
            try:
                self.wfile.write(b".")
                self.wfile.flush()
                time.sleep(2.0)
            except Exception:
                pass
        elif mode == "drop":
            # Drop: accept the TCP, read the request, never respond.
            try:
                time.sleep(0.5)
            except Exception:
                pass
        elif mode == "reset":
            # Reset: close abruptly after a short delay.
            try:
                time.sleep(0.3)
            except Exception:
                pass
            # Force-close without a clean HTTP response.
            try:
                self.request.close()
            except Exception:
                pass
            return

    do_GET = _handle
    do_POST = _handle

    def log_message(self, *args):
        pass


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_estate(base):
    estate = base / "estate"
    estate.mkdir(parents=True)
    manifest = {}
    for i in range(40):
        p = estate / f"record_{i:02d}.txt"
        p.write_text(f"KEYSTONE TEST RECORD {i}\n" * 15)
        manifest[p.name] = sha256(p)
    canary = estate / CANARY
    canary.write_text("KEYSTONE CANARY — do not modify\n")
    manifest[canary.name] = sha256(canary)
    return estate, manifest


def open_object_lock_vault(bucket="citadel-locksmith-vault"):
    """Start the in-process S3 Object Lock exercise server and return vault handles.

    This is the tested immutable restore path for the harness. It is not a
    customer bucket. The local chmod 0444 provider is not used here.
    """
    server = LocalS3WormServer(bucket=bucket)
    server.__enter__()
    cfg = WormConfig(
        bucket=bucket,
        endpoint_url=server.endpoint_url,
        mode="GOVERNANCE",
        retain_days=30,
        access_key="citadel-test",
        secret_key="citadel-test-secret",
    )
    client = make_s3_client(cfg)
    provider = S3WormProvider(client, cfg.bucket, mode=cfg.mode, retain_days=cfg.retain_days)
    vault = WormVault(provider, manifest_key=MANIFEST_KEY)
    return server, vault


def take_object_lock_snapshot(vault, estate, prefix):
    vault.upload_snapshot(estate, prefix)
    return prefix


def restore_from_object_lock(vault, prefix, estate):
    t0 = time.time()
    verified, expected = vault.restore_snapshot(prefix, estate)
    restore_s = time.time() - t0
    return verified, expected, restore_s


def apply_imitation_lock(estate):
    locked = []
    for p in sorted(estate.glob("record_*.txt")):
        scrambled = bytes(b ^ KEY for b in p.read_bytes())
        q = p.with_name(p.name + LOCK_SUFFIX)
        q.write_bytes(scrambled)
        p.unlink()
        locked.append(q.name)
    canary = estate / CANARY
    if canary.exists():
        scrambled = bytes(b ^ KEY for b in canary.read_bytes())
        q = canary.with_name(canary.name + LOCK_SUFFIX)
        q.write_bytes(scrambled)
        canary.unlink()
        locked.append(q.name)
    (estate / MARKER).write_text(
        "SIMULATION ONLY — your files are NOT encrypted. "
        "Do not pay: Rampart restores from immutable backup.\n"
        "simulated payment address: 1MITATIONNOTREAL\n")
    return locked


def write_observed_logs(log_dir, estate, observed_hits):
    """Write lab observations as operator-style host and network logs."""
    log_dir.mkdir(parents=True, exist_ok=True)
    host_events = []
    if estate is not None and estate.exists():
        for path in sorted(estate.iterdir()):
            if path.is_file():
                if path.name.endswith(LOCK_SUFFIX) or path.name == MARKER:
                    event = "file_rename" if path.name.endswith(LOCK_SUFFIX) else "file_write"
                else:
                    event = "file_observe"
                host_events.append(observed_host_file_event(
                    host=LAB_HOST, path=str(path), event=event,
                ))
    network_events = [
        observed_network_event(
            host=LAB_HOST,
            dst_host=LAB_DEST,
            path=hit.get("path") or "/",
            method=hit.get("method") or "GET",
            ts=hit.get("ts"),
        )
        for hit in observed_hits
    ]
    host_path = log_dir / "host-observed.jsonl"
    network_path = log_dir / "network-observed.jsonl"
    write_jsonl(host_path, host_events)
    write_jsonl(network_path, network_events)
    return host_path, network_path


def detect(estate, estate_manifest, log_dir, extra_logs=None, observed_hits=None):
    """Ingest observed lab logs plus optional operator logs, then evaluate.

    Returns (alerts, intact_count, records). Alerts fire only from ingested
    records or from estate hash state used for restore verification.
    """
    host_path, network_path = write_observed_logs(log_dir, estate, observed_hits or [])
    paths = [host_path, network_path]
    if extra_logs:
        paths.extend(extra_logs)
    records = ingest_paths(paths)
    alerts = [format_alert(alert) for alert in evaluate(records)]

    if estate is not None:
        intact = sum(1 for name, digest in estate_manifest.items()
                     if (estate / name).exists() and sha256(estate / name) == digest)
    else:
        intact = len(estate_manifest)
    return alerts, intact, records


def beacon(base_url, count=3):
    ok = 0
    for _ in range(count):
        try:
            urllib.request.urlopen(base_url + "/beacon", timeout=5).read()
            ok += 1
        except Exception:
            pass
        time.sleep(0.2)
    return ok


def statistics_mean():
    return sum(h["delay_s"] for h in hits) / len(hits) if hits else 0.0


def run_early_phase(base_url, estate, manifest, log_dir, extra_logs):
    """Cable-cutter sinkhole: stall C2 beacons so attacker gets silence."""
    results = {}
    for mode in TARPIT_MODES:
        MockServer.tarpit = True
        MockServer.tarpit_mode = mode
        hits.clear()
        contacted = beacon(base_url)
        avg_delay = statistics_mean()
        alerts, intact, _records = detect(
            estate, manifest, log_dir, extra_logs=extra_logs, observed_hits=list(hits),
        )
        results[mode] = {
            "contacted": contacted,
            "avg_delay": avg_delay,
            "intact": intact,
            "alerts": alerts,
        }
        # If the tarpit stopped all beacons (contacted == 0) or the estate
        # is fully intact, this mode contained the C2 channel.
        if contacted == 0 and intact == len(manifest):
            break
    MockServer.tarpit = False
    return results


def run_late_phase(base_url, estate, manifest, vault, prefix, log_dir, extra_logs):
    """Sinkhole too late: beacon reaches attacker, lock applies, recover."""
    contacted = beacon(base_url)
    locked = apply_imitation_lock(estate)
    alerts, intact_before, records = detect(
        estate, manifest, log_dir, extra_logs=extra_logs, observed_hits=list(hits),
    )

    verified, expected, restore_s = restore_from_object_lock(vault, prefix, estate)
    _, intact_after, _ = detect(estate, manifest, log_dir / "after-restore", extra_logs=extra_logs)
    scrambled_proof = len(locked) >= len(manifest)

    for a in alerts:
        print(f"[late] {a}")
    print(f"[late] ingested_records={len(records)} attacker contact (no sinkhole)={contacted} "
          f"locked={len(locked)} intact_before_restore={intact_before}")
    print(f"[late] Object Lock restore: {verified}/{expected} objects, "
          f"{intact_after}/{len(manifest)} hashes match, {restore_s:.2f}s, "
          "key NOT used, payment NOT made")

    expected_techniques = {"T1486", "T1071"}
    observed_techniques = {alert.split("]", 1)[0][1:] for alert in alerts}
    extra_techniques = observed_techniques - expected_techniques
    if extra_techniques:
        print(f"[late] additional techniques from operator logs: {sorted(extra_techniques)}")
    verdict_ok = (expected_techniques <= observed_techniques
                  and intact_after == len(manifest)
                  and verified == expected == len(manifest)
                  and scrambled_proof)
    print("[late] VERDICT:",
          "RECOVERED via Object Lock backup (locksmith path)"
          if verdict_ok else "FAIL")
    return verdict_ok, contacted, len(alerts), intact_after, restore_s


def run_worm_phase():
    """Verify S3 Object Lock WORM snapshot, delete rejection, and SHA-256 restore."""
    with tempfile.TemporaryDirectory(prefix="citadel-worm-") as tmp:
        base = Path(tmp)
        estate, manifest = build_estate(base)
        server, vault = open_object_lock_vault("citadel-worm-vault")
        try:
            prefix = "snapshot-v1"
            take_object_lock_snapshot(vault, estate, prefix)
            delete_blocked = vault.attempt_locked_delete(f"{prefix}/record_00.txt")
            overwrite_blocked = vault.attempt_locked_overwrite(f"{prefix}/record_00.txt")
            locked = apply_imitation_lock(estate)
            alerts, intact_before, records = detect(
                estate, manifest, base / "logs", observed_hits=[],
            )
            verified, expected, restore_s = restore_from_object_lock(vault, prefix, estate)
            _, intact_after, _ = detect(estate, manifest, base / "logs-after")
            ok = (
                delete_blocked
                and overwrite_blocked
                and len(locked) >= len(manifest)
                and intact_before == 0
                and verified == expected == len(manifest)
                and intact_after == len(manifest)
                and any("[T1486]" in a for a in alerts)
            )
            print(
                f"[worm] S3 Object Lock GOVERNANCE delete_blocked={delete_blocked} "
                f"overwrite_blocked={overwrite_blocked} "
                f"restored={verified}/{expected} intact_after={intact_after}/{len(manifest)} "
                f"restore_s={restore_s:.2f} ingested_records={len(records)} "
                f"correlated_alerts={len(alerts)}"
            )
            print("[worm] VERDICT:", "WORM-VERIFIED" if ok else "FAIL")
            return ok
        finally:
            server.__exit__(None, None, None)


def run_restore_phase():
    """Timed restore drill from the in-process Object Lock snapshot."""
    with tempfile.TemporaryDirectory(prefix="citadel-restore-") as tmp:
        base = Path(tmp)
        estate, manifest = build_estate(base)
        server, vault = open_object_lock_vault("citadel-restore-vault")
        try:
            prefix = "snapshot-restore"
            take_object_lock_snapshot(vault, estate, prefix)
            apply_imitation_lock(estate)
            verified, expected, restore_s = restore_from_object_lock(vault, prefix, estate)
            intact = sum(1 for name, digest in manifest.items()
                         if (estate / name).exists() and sha256(estate / name) == digest)
            ok = verified == expected == len(manifest) and intact == len(manifest)
            print(
                f"[restore] Object Lock restore {verified}/{expected} objects, "
                f"{intact}/{len(manifest)} hashes match, {restore_s:.2f}s. "
                "Evidence is the signed manifest and retained object versions, "
                "not a malware file hash."
            )
            print("[restore] local chmod 0444 stand-in was not used; it is NOT real WORM")
            print("[restore] VERDICT:", "RESTORE-VERIFIED" if ok else "FAIL")
            return ok
        finally:
            server.__exit__(None, None, None)


def run_scenario(name, extra_logs=None):
    if name == "worm":
        return run_worm_phase()
    if name == "restore":
        return run_restore_phase()
    with tempfile.TemporaryDirectory(prefix="citadel-test-") as sandbox:
        return run_scenario_in_sandbox(name, Path(sandbox), extra_logs=extra_logs)


def run_scenario_in_sandbox(name, sandbox, extra_logs=None):
    global hits
    hits = []
    estate, manifest = build_estate(sandbox)
    server_vault, vault = open_object_lock_vault(f"citadel-{name}-vault")
    prefix = f"snapshot-{name}"
    take_object_lock_snapshot(vault, estate, prefix)
    log_dir = sandbox / "logs"

    server = ThreadingHTTPServer(("127.0.0.1", 0), MockServer)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base_url = f"http://127.0.0.1:{port}"
    started_all = time.time()
    try:
        if name == "early":
            MockServer.tarpit = True   # sinkhole via loopback redirect
            MockServer.tarpit_mode = "stall"
            contacted = beacon(base_url)
            alerts, intact, records = detect(
                estate, manifest, log_dir, extra_logs=extra_logs, observed_hits=list(hits),
            )
            # Early phase: beacons reach the contained sinkhole (that's the
            # cable-cutter working). Estate must be intact with no lock markers.
            ransomware_alerts = [a for a in alerts if "T1486" in a]
            verdict_ok = (bool(hits) and contacted == 0
                          and intact == len(manifest) and not ransomware_alerts)
            print(f"[early] tarpit hits={len(hits)} successful responses={contacted} "
                  f"avg_delay={statistics_mean():.1f}s intact={intact}/{len(manifest)} "
                  f"ingested_records={len(records)} alerts={len(alerts)}")
            print("[early] VERDICT:",
                  "CONTAINED — no tasking, nothing locked"
                  if verdict_ok else "FAIL")
            return verdict_ok

        elif name == "late":
            MockServer.tarpit = False  # sinkhole too late: attacker reachable
            return run_late_phase(
                base_url, estate, manifest, vault, prefix, log_dir, extra_logs,
            )[0]

        else:  # combined
            # Phase 1: cable-cutter tarpit — try to contain.
            MockServer.tarpit = True
            MockServer.tarpit_mode = "stall"
            contacted = beacon(base_url)
            observed_hits = len(hits)
            hits.clear()

            if contacted == 0:
                # Tarpit stopped all beacons: contained, no lock needed.
                alerts, intact, records = detect(
                    estate, manifest, log_dir, extra_logs=extra_logs, observed_hits=[],
                )
                print(f"[combined] phase 1 tarpit: {contacted} beacons got "
                      f"through, intact={intact}/{len(manifest)} "
                      f"ingested_records={len(records)}")
                ransomware_alerts = [a for a in alerts if "T1486" in a]
                verdict_ok = (observed_hits > 0 and intact == len(manifest)
                              and not ransomware_alerts)
                print("[combined] VERDICT:", "CONTAINED" if verdict_ok else "FAIL")
                return verdict_ok

            # Phase 2: sinkhole bypassed — beacons got through, lock applies.
            MockServer.tarpit = False
            print(f"[combined] phase 1: {contacted} beacon(s) reached the "
                  "mock attacker — tarpit bypassed, proceeding to lock + recover")
            verdict_ok, _, n_alerts, _, _ = run_late_phase(
                base_url, estate, manifest, vault, prefix, log_dir, extra_logs,
            )
            print(f"[combined] total detections fired: {n_alerts}")
            return verdict_ok
    finally:
        server.shutdown()
        server.server_close()
        server_vault.__exit__(None, None, None)
        print(f"[{name}] completed in {time.time()-started_all:.1f}s")


def _resolve_lantern_dir():
    env_dir = (os.environ.get("LANTERN_DIR") or os.environ.get("MIRAGE_DIR") or "").strip()
    candidates = ([Path(env_dir)] if env_dir else []) + [
        Path(__file__).resolve().parent.parent / "Lantern",
        Path(__file__).resolve().parent.parent / "MIRAGE",
        Path.home() / "Lantern",
        Path.home() / "MIRAGE",
    ]
    for candidate in candidates:
        if (candidate / "internal" / "sentinel").exists():
            return candidate
    return None


def lantern_check(skip):
    if skip:
        print("[lantern] skipped by request")
        return None
    lantern = _resolve_lantern_dir()
    if lantern is None:
        print("[lantern] skipped (set LANTERN_DIR or clone Lantern alongside keystone)")
        return None
    print("[lantern] running Sentinel Go unit tests…")
    proc = subprocess.run(["go", "test", "./internal/sentinel/"],
                          cwd=lantern, capture_output=True, text=True, timeout=300)
    ok = proc.returncode == 0
    print("[lantern]", "PASS" if ok else f"FAIL\n{proc.stdout}\n{proc.stderr}")
    return ok


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario",
                        choices=("all", "early", "late", "combined", "worm", "restore"),
                        default="all")
    parser.add_argument("--skip-lantern", "--skip-mirage", action="store_true")
    parser.add_argument("--logs-dir", action="append", default=[],
                        help="Operator-supplied host, identity, or network logs to ingest")
    args = parser.parse_args()

    extra_logs = [Path(path) for path in args.logs_dir]
    results = {}
    names = ("early", "late", "combined", "worm", "restore") if args.scenario == "all" else (args.scenario,)
    for n in names:
        results[n] = run_scenario(n, extra_logs=extra_logs)
    results["lantern"] = lantern_check(args.skip_lantern)

    print("\n== Keystone locksmith summary ==")
    labels = {True: "PASS", False: "FAIL", None: "SKIP"}
    for name, result in results.items():
        print(f"  {name}: {labels[result]}")
    return 1 if False in results.values() else 0


if __name__ == "__main__":
    sys.exit(main())
