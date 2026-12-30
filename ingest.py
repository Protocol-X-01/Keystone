#!/usr/bin/env python3
"""Ingest operator-supplied host, identity, and network records.

This is a file ingest path, not a live sensor. The first version reads logs an
operator exports from EDR, identity, DNS, proxy, or flow tools. Detections run
over the normalized records. A source IP, country, or file hash is stored as
context when present; none of those fields is a detection key, and none of them
locates an attacker.

Supported inputs: JSON Lines, a JSON array or object, and CSV with a header.
A directory is walked for those file types. Channel is taken from an explicit
field, from the filename, or from the record shape.

Usage:
  python3 ingest.py --self-test
  python3 ingest.py --host host.jsonl --identity identity.jsonl --network dns.jsonl --detect
  python3 ingest.py --logs-dir ./exports --out ingested.jsonl --detect
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


CHANNELS = ("host", "identity", "network")
LOG_SUFFIXES = {".json", ".jsonl", ".ndjson", ".csv", ".log"}

# Filename hints used only when a record has no channel field.
HOST_NAME_HINTS = ("host", "edr", "sysmon", "endpoint", "windows", "auditd", "osquery")
IDENTITY_NAME_HINTS = ("identity", "signin", "sign-in", "idp", "entra", "okta", "azuread", "mfa")
NETWORK_NAME_HINTS = ("network", "dns", "proxy", "flow", "zeek", "suricata", "firewall", "vpn")

HOST_FIELD_HINTS = (
    "CommandLine", "Image", "TargetImage", "GrantedAccess", "CallTrace",
    "OriginalFileName", "TargetFilename", "ServiceName", "ParentImage",
)
IDENTITY_FIELD_HINTS = (
    "UserPrincipalName", "userPrincipalName", "OperationName", "ActivityDisplayName",
    "mfa_method", "RoleDisplayName", "session_id", "token_id",
)
NETWORK_FIELD_HINTS = (
    "QueryName", "QueryType", "qname", "qtype", "dst_host", "dest_host",
)

# Detection strings already present in the bundled Rampart Sigma pack. Matching
# them here is defensive evaluation of ingested records, not an execution path.
SHADOW_MARKERS = (
    ("vssadmin", "delete", "shadows"),
    ("wmic", "shadowcopy", "delete"),
    ("win32_shadowcopy", "delete"),
    ("win32_shadowcopy", "remove-ciminstance"),
    ("wbadmin", "delete"),
    ("diskshadow", "delete"),
)
LSASS_ACCESS_MASKS = (
    "0x1010", "0x1038", "0x1410", "0x1438", "0x143a", "0x1450", "0x1458",
    "0x14c8", "0x1fffff",
)
LSASS_DUMP_MODULES = ("comsvcs.dll", "dbgcore.dll", "dbghelp.dll")
LATERAL_MARKERS = (
    "net use ", "/node:", "process call create", "psexec", "winrs -r:", "mstsc /v:",
    "\\admin$", "\\c$", "\\ipc$",
)
IMPAIR_TARGETS = (
    "defender", "windefend", "sentinel", "crowdstrike", "csagent", "carbonblack",
    "sophos", "mcafee", "symantec", "sense", "mbam",
)
BACKUP_SERVICES = ("vss", "backup", "srservice", "wer")
LOCK_SUFFIXES = (".keystone-locked", ".citadel-locked", ".locked", ".encrypted", ".enc", ".crypt")
CANARY_NAMES = (
    "bastion-canary-do-not-encrypt.txt",
    "citadel-canary-do-not-encrypt.txt",
    "keystone-canary-do-not-encrypt.txt",
)
PRIVILEGED_ROLES = (
    "global administrator", "company administrator", "privileged role administrator",
    "security administrator", "exchange administrator", "sharepoint administrator",
    "domain admins", "enterprise admins", "administrators",
)


def _lower(value: Any) -> str:
    return str(value).strip().lower() if value is not None else ""


def _first(record: dict, *keys: str) -> Any:
    for key in keys:
        if key in record and record[key] not in (None, ""):
            return record[key]
        lowered = {str(k).lower(): v for k, v in record.items()}
        if key.lower() in lowered and lowered[key.lower()] not in (None, ""):
            return lowered[key.lower()]
    return None


def flatten(obj: Any, prefix: str = "") -> dict[str, Any]:
    """Flatten nested JSON so ECS-style and Windows-style exports share keys."""
    out: dict[str, Any] = {}
    if isinstance(obj, dict):
        for key, value in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, dict):
                out.update(flatten(value, path))
            elif isinstance(value, list) and value and all(isinstance(item, dict) for item in value):
                out[path] = value
                for index, item in enumerate(value):
                    out.update(flatten(item, f"{path}.{index}"))
            else:
                out[path] = value
                out[str(key)] = value
    else:
        out[prefix or "value"] = obj
    return out


def parse_timestamp(value: Any) -> str | None:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()
    except ValueError:
        return str(value)


def classify_channel(record: dict, filename: str = "") -> str:
    explicit = _lower(_first(record, "channel", "log_channel", "keystone_channel"))
    if explicit in CHANNELS:
        return explicit
    name = filename.lower()
    if any(hint in name for hint in IDENTITY_NAME_HINTS):
        return "identity"
    if any(hint in name for hint in NETWORK_NAME_HINTS):
        return "network"
    if any(hint in name for hint in HOST_NAME_HINTS):
        return "host"
    keys = {str(k) for k in record}
    lowered = {k.lower() for k in keys}
    if any(hint.lower() in lowered or hint in keys for hint in IDENTITY_FIELD_HINTS):
        return "identity"
    if any(hint.lower() in lowered or hint in keys for hint in NETWORK_FIELD_HINTS):
        return "network"
    if any(hint.lower() in lowered or hint in keys for hint in HOST_FIELD_HINTS):
        return "host"
    event = _lower(_first(record, "event", "event_type", "category", "OperationName", "ActivityDisplayName"))
    if any(token in event for token in ("signin", "sign-in", "mfa", "role", "token", "password")):
        return "identity"
    if any(token in event for token in ("dns", "http", "flow", "proxy", "tls")):
        return "network"
    return "host"


def normalize_record(raw: dict, *, source: str, default_channel: str | None = None) -> dict[str, Any]:
    flat = flatten(raw)
    channel = default_channel or classify_channel(flat, Path(source).name)
    host = _first(flat, "host", "hostname", "Computer", "ComputerName", "device_name", "DeviceName", "agent.hostname")
    user = _first(
        flat, "user", "User", "UserPrincipalName", "userPrincipalName", "SubjectUserName",
        "TargetUserName", "AccountName", "user.name", "initiatedBy.user.userPrincipalName",
    )
    event = _first(
        flat, "event", "event_type", "category", "OperationName", "ActivityDisplayName",
        "event.action", "ActionType",
    )
    record = {
        "channel": channel,
        "source": source,
        "ts": parse_timestamp(_first(flat, "ts", "timestamp", "TimeGenerated", "@timestamp", "UtcTime", "event.created", "time")),
        "host": str(host) if host is not None else None,
        "user": str(user) if user is not None else None,
        "event": str(event) if event is not None else None,
        "result": _first(flat, "result", "ResultType", "Status", "outcome", "event.outcome"),
        "Image": _first(flat, "Image", "process.executable", "ImagePath", "process_path", "FolderPath"),
        "OriginalFileName": _first(flat, "OriginalFileName", "process.pe.original_file_name", "original_file_name"),
        "CommandLine": _first(flat, "CommandLine", "command_line", "process.command_line", "process", "ProcessCommandLine"),
        "ParentImage": _first(flat, "ParentImage", "process.parent.executable"),
        "TargetImage": _first(flat, "TargetImage", "winlog.event_data.TargetImage", "TargetProcessName"),
        "SourceImage": _first(flat, "SourceImage", "winlog.event_data.SourceImage", "InitiatingProcessFileName"),
        "GrantedAccess": _first(flat, "GrantedAccess", "winlog.event_data.GrantedAccess"),
        "CallTrace": _first(flat, "CallTrace", "winlog.event_data.CallTrace"),
        "TargetFilename": _first(flat, "TargetFilename", "file.path", "file_path", "TargetFileName"),
        "ServiceName": _first(flat, "ServiceName", "winlog.event_data.ServiceName"),
        "StartType": _first(flat, "StartType", "winlog.event_data.StartType"),
        "QueryName": _first(flat, "QueryName", "qname", "dns.question.name", "query", "dns_query"),
        "QueryType": _first(flat, "QueryType", "qtype", "dns.question.type", "query_type"),
        "dst_host": _first(flat, "dst_host", "dest_host", "destination.domain", "url.domain", "hostname", "server_name"),
        "path": _first(flat, "path", "url.path", "uri"),
        "method": _first(flat, "method", "http.request.method", "http_method"),
        "mfa_method": _first(flat, "mfa_method", "AuthenticationMethod", "authenticationMethod", "auth_method"),
        "role": _first(flat, "role", "RoleDisplayName", "roleDisplayName", "GroupName"),
        "session_id": _first(flat, "session_id", "SessionId", "CorrelationId", "correlationId"),
        "token_id": _first(flat, "token_id", "TokenId", "uniqueTokenIdentifier"),
        "device_id": _first(flat, "device_id", "DeviceId", "deviceId", "device.device_id"),
        "account_state": _first(flat, "account_state", "AccountEnabled", "accountEnabled"),
        # Context only. These fields never decide an alert on their own.
        "src_ip": _first(flat, "src_ip", "SourceIP", "ipAddress", "client.ip", "source.ip", "IPAddress"),
        "dst_ip": _first(flat, "dst_ip", "dest_ip", "DestinationIP", "destination.ip"),
        "country": _first(flat, "country", "Country", "location.country", "geo.country_iso_code"),
        "sha256": _first(flat, "sha256", "SHA256", "hash.sha256", "file.hash.sha256"),
        "raw": raw,
    }
    return record


def _read_json_records(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        return []
    if path.suffix.lower() in {".jsonl", ".ndjson", ".log"} or "\n" in text and not text.startswith("[") and not text.startswith("{"):
        records = []
        for line_no, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no}: invalid JSON ({exc})") from exc
            if isinstance(item, dict):
                records.append(item)
            else:
                raise ValueError(f"{path}:{line_no}: expected a JSON object")
        return records
    payload = json.loads(text)
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("records", "events", "value", "logs", "data"):
            nested = payload.get(key)
            if isinstance(nested, list):
                return [item for item in nested if isinstance(item, dict)]
        return [payload]
    raise ValueError(f"{path}: expected JSON object or array")


def _read_csv_records(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8", errors="replace") as handle:
        reader = csv.DictReader(handle)
        return [dict(row) for row in reader]


def read_log_file(path: Path, default_channel: str | None = None) -> list[dict]:
    suffix = path.suffix.lower()
    if suffix == ".csv":
        raw_records = _read_csv_records(path)
    else:
        raw_records = _read_json_records(path)
    return [
        normalize_record(item, source=str(path), default_channel=default_channel)
        for item in raw_records
    ]


def iter_log_files(root: Path) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.suffix.lower() in LOG_SUFFIXES:
            yield path


def ingest_paths(
    paths: Iterable[Path | str],
    *,
    default_channel: str | None = None,
) -> list[dict]:
    records: list[dict] = []
    for raw_path in paths:
        path = Path(raw_path)
        if not path.exists():
            raise FileNotFoundError(f"log path not found: {path}")
        for file_path in iter_log_files(path):
            records.extend(read_log_file(file_path, default_channel=default_channel))
    records.sort(key=lambda item: (item.get("ts") or "", item.get("source") or ""))
    return records


def write_jsonl(path: Path, records: Iterable[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            payload = {key: value for key, value in record.items() if key != "raw"}
            handle.write(json.dumps(payload, sort_keys=True) + "\n")


def hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_evidence_pack(pack_dir: Path, records: list[dict], source_paths: Iterable[Path | str], alerts: list[dict] | None = None) -> Path:
    """Write an evidence pack of ingested records, source hashes, and detections.

    The pack preserves source IP, country, and file hashes when those fields were
    present in the operator logs. Those fields are not a location verdict.
    """
    pack_dir.mkdir(parents=True, exist_ok=True)
    write_jsonl(pack_dir / "ingested.jsonl", records)
    sources: dict[str, str] = {}
    for raw_path in source_paths:
        path = Path(raw_path)
        if not path.exists():
            continue
        for file_path in iter_log_files(path):
            sources[str(file_path)] = hash_file(file_path)
    (pack_dir / "sources.sha256.json").write_text(
        json.dumps(sources, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    payload = {
        "alerts": alerts if alerts is not None else evaluate(records),
        "limits": (
            "This pack preserves ingested records for later reconstruction. "
            "It does not locate an attacker. Source IP, country, and file hash "
            "are preserved fields, not the verdict."
        ),
    }
    (pack_dir / "detections.json").write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (pack_dir / "LIMITS.txt").write_text(payload["limits"] + "\n", encoding="utf-8")
    return pack_dir


def _contains_all(text: str, parts: tuple[str, ...]) -> bool:
    return all(part in text for part in parts)


def _alert(technique: str, message: str, record: dict | None = None) -> dict[str, Any]:
    alert = {
        "technique": technique,
        "message": message,
        "channel": None if record is None else record.get("channel"),
        "host": None if record is None else record.get("host"),
        "user": None if record is None else record.get("user"),
        "source": None if record is None else record.get("source"),
    }
    return alert


def evaluate(records: list[dict]) -> list[dict]:
    """Evaluate ingested records. IP, country, and file hash never key an alert."""
    alerts: list[dict] = []
    host_records = [r for r in records if r.get("channel") == "host"]
    identity_records = [r for r in records if r.get("channel") == "identity"]
    network_records = [r for r in records if r.get("channel") == "network"]

    lock_files = []
    canary_hits = []
    for record in host_records:
        target = _lower(record.get("TargetFilename") or record.get("path"))
        command = _lower(record.get("CommandLine"))
        image = _lower(record.get("Image"))
        original = _lower(record.get("OriginalFileName"))
        target_image = _lower(record.get("TargetImage"))
        granted = _lower(record.get("GrantedAccess"))
        call_trace = _lower(record.get("CallTrace"))
        service = _lower(record.get("ServiceName"))
        start_type = _lower(record.get("StartType"))
        event = _lower(record.get("event"))

        if any(target.endswith(suffix) for suffix in LOCK_SUFFIXES):
            lock_files.append(record)
        write_like = event in {
            "file_modify", "file_rename", "file_delete", "file_lock",
            "modified", "deleted", "rename", "delete",
        } or any(target.endswith(suffix) for suffix in LOCK_SUFFIXES)
        if write_like and any(target.endswith(name) or target.endswith(name + suffix)
                              for name in CANARY_NAMES for suffix in ("",) + LOCK_SUFFIXES):
            canary_hits.append(record)
        if target.endswith("locked_by_simulation.txt") or target.endswith("readme_to_decrypt.txt"):
            alerts.append(_alert("T1486", "ransom marker recorded in host file events", record))

        if _contains_all(command, ("vssadmin", "delete", "shadows")) or (
            original == "vssadmin.exe" and _contains_all(command, ("delete", "shadows"))
        ):
            alerts.append(_alert("T1490", "shadow-copy deletion command in host process record", record))
        elif any(_contains_all(command, marker) for marker in SHADOW_MARKERS[1:]):
            alerts.append(_alert("T1490", "backup or shadow-copy deletion command in host process record", record))
        elif "bcdedit" in command and "recoveryenabled" in command and re.search(r"(?:^|[^a-z])no(?:[^a-z]|$)", command):
            alerts.append(_alert("T1490", "boot recovery disabled in host process record", record))
        elif image.endswith("\\diskshadow.exe") or original == "diskshadow.exe":
            alerts.append(_alert("T1490", "diskshadow execution in host process record", record))

        if target_image.endswith("\\lsass.exe") and any(mask in granted for mask in LSASS_ACCESS_MASKS):
            alerts.append(_alert("T1003.001", "LSASS process access with a dump-capable mask", record))
        elif target_image.endswith("\\lsass.exe") and any(module in call_trace for module in LSASS_DUMP_MODULES):
            alerts.append(_alert("T1003.001", "LSASS process access with a dump module in the call trace", record))
        elif _contains_all(command, ("comsvcs", "minidump")) or _contains_all(command, ("comsvcs", "#24")) or _contains_all(command, ("procdump", "lsass")):
            alerts.append(_alert("T1003.001", "LSASS dump command line in host process record", record))

        if any(marker in command for marker in LATERAL_MARKERS):
            alerts.append(_alert("T1021", "remote-service or administrative-share command in host process record", record))

        impair_cmd = any(token in command for token in ("stop", "delete", "disabled", "disablerealtimemonitoring", "stop-service"))
        if impair_cmd and any(target_name in command for target_name in IMPAIR_TARGETS):
            alerts.append(_alert("T1562", "security-tool stop or disable command in host process record", record))
        elif "disableantispyware" in command:
            alerts.append(_alert("T1562", "Defender policy tamper in host process record", record))

        if service and any(name in service for name in BACKUP_SERVICES) and start_type.endswith("disabled"):
            alerts.append(_alert("T1489", "backup or recovery service disabled in host service record", record))
        elif event in {"service_stop", "service_disabled"} and any(name in (service or command) for name in BACKUP_SERVICES):
            alerts.append(_alert("T1489", "backup or recovery service stop in host service record", record))

    if len(lock_files) > 30:
        alerts.append(_alert("T1486", f"mass file lock or rename: {len(lock_files)} host file events"))
    if canary_hits:
        alerts.append(_alert("T1486", "canary file touched in host file events", canary_hits[0]))

    # Network: periodicity and query shape, keyed by host + destination name.
    http_groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    dns_nxdomain: dict[str, int] = defaultdict(int)
    for record in network_records:
        query = str(record.get("QueryName") or "")
        qtype = str(record.get("QueryType") or "").upper()
        host = str(record.get("host") or "unknown-host")
        if query:
            if len(query) >= 55 or (qtype in {"TXT", "NULL"} and len(query) >= 40):
                alerts.append(_alert("T1071.004", "long or TXT/NULL DNS query in network record", record))
            result = _lower(record.get("result") or record.get("event"))
            if "nxdomain" in result:
                dns_nxdomain[host] += 1
        dest = str(record.get("dst_host") or record.get("path") or "")
        event = _lower(record.get("event"))
        if dest and event in {"", "http", "https", "beacon", "proxy", "flow"}:
            http_groups[(host, dest.lower())].append(record)
    for (host, dest), group in http_groups.items():
        if len(group) >= 3:
            alerts.append(_alert(
                "T1071",
                f"repeated application connections from host {host} to destination name {dest} ({len(group)} records)",
                group[0],
            ))
    for host, count in dns_nxdomain.items():
        if count > 30:
            alerts.append(_alert("T1071.004", f"NXDOMAIN burst from host {host}: {count} network records"))

    # Identity: account, MFA, privilege, and leftover session/token use.
    by_user: dict[str, list[dict]] = defaultdict(list)
    for record in identity_records:
        user = str(record.get("user") or "unknown-user")
        by_user[user].append(record)
        event = _lower(record.get("event"))
        role = _lower(record.get("role"))
        result = _lower(record.get("result"))
        success = result in {"", "success", "0", "succeeded", "ok"}

        if any(token in event for token in ("mfa", "authenticationmethod", "security info", "strongauthentication")):
            alerts.append(_alert("IDENTITY", "MFA method registered or changed", record))
        if any(token in event for token in ("add member to role", "role assign", "privileged", "add-rolemember")) or (
            role and any(name in role for name in PRIVILEGED_ROLES)
        ):
            alerts.append(_alert("IDENTITY", "privileged role or group assignment", record))
        if any(token in event for token in ("add user", "create user", "account create", "userregistered")):
            alerts.append(_alert("IDENTITY", "new account created", record))
        if success and any(token in event for token in ("signin", "sign-in", "token", "session")):
            state = _lower(record.get("account_state"))
            if state in {"disabled", "false", "0"}:
                alerts.append(_alert("IDENTITY", "successful session or token use on a disabled account", record))

    for user, group in by_user.items():
        resets = [r for r in group if any(token in _lower(r.get("event")) for token in ("password reset", "password_reset", "reset password"))]
        disables = [r for r in group if any(token in _lower(r.get("event")) for token in ("disable", "account disabled", "account_disable"))]
        mfa_changes = [r for r in group if any(token in _lower(r.get("event")) for token in ("mfa", "authenticationmethod", "security info"))]
        sessions = [
            r for r in group
            if any(token in _lower(r.get("event")) for token in ("signin", "sign-in", "token", "session"))
            and _lower(r.get("result")) in {"", "success", "0", "succeeded", "ok"}
        ]
        if resets and sessions:
            reset_ts = min((r.get("ts") or "") for r in resets)
            later = [r for r in sessions if (r.get("ts") or "") >= reset_ts]
            pre_reset_tokens = {r.get("token_id") or r.get("session_id") for r in group if (r.get("ts") or "") < reset_ts}
            leftover = [
                r for r in later
                if (r.get("token_id") or r.get("session_id")) in pre_reset_tokens and (r.get("token_id") or r.get("session_id"))
            ]
            if leftover:
                alerts.append(_alert(
                    "IDENTITY",
                    f"session or token issued before password reset still used afterwards for {user}",
                    leftover[0],
                ))
        if disables and sessions:
            disable_ts = min((r.get("ts") or "") for r in disables)
            later = [r for r in sessions if (r.get("ts") or "") >= disable_ts]
            if later:
                alerts.append(_alert(
                    "IDENTITY",
                    f"successful session or token use after account disable for {user}",
                    later[0],
                ))
        if mfa_changes and sessions:
            mfa_ts = min((r.get("ts") or "") for r in mfa_changes)
            later = [r for r in sessions if (r.get("ts") or "") >= mfa_ts]
            if later:
                alerts.append(_alert(
                    "IDENTITY",
                    f"successful sign-in after MFA method change for {user}",
                    later[0],
                ))

    # Deduplicate identical technique+message+host+user rows while keeping order.
    seen: set[tuple] = set()
    unique: list[dict] = []
    for alert in alerts:
        key = (alert["technique"], alert["message"], alert.get("host"), alert.get("user"))
        if key in seen:
            continue
        seen.add(key)
        unique.append(alert)
    return unique


def format_alert(alert: dict) -> str:
    technique = alert.get("technique") or "ALERT"
    return f"[{technique}] {alert.get('message')}"


def observed_host_file_event(*, host: str, path: str, event: str, ts: str | None = None) -> dict:
    return {
        "channel": "host",
        "ts": ts or datetime.now(timezone.utc).isoformat(),
        "host": host,
        "event": event,
        "TargetFilename": path,
    }


def observed_network_event(*, host: str, dst_host: str, path: str, method: str, ts: str | None = None) -> dict:
    return {
        "channel": "network",
        "ts": ts or datetime.now(timezone.utc).isoformat(),
        "host": host,
        "event": "http",
        "dst_host": dst_host,
        "path": path,
        "method": method,
    }


def _write_fixture_tree(root: Path) -> dict[str, Path]:
    host = root / "host-edr.jsonl"
    identity = root / "identity-signin.jsonl"
    network = root / "network-dns.jsonl"
    ip_only = root / "identity-ip-only.jsonl"
    host.write_text(
        "\n".join([
            json.dumps({
                "UtcTime": "2026-12-28T10:00:00Z",
                "Computer": "ws-17",
                "User": "ops",
                "Image": r"C:\Windows\System32\cmd.exe",
                "CommandLine": "cmd /c vssadmin delete shadows /all /quiet",
            }),
            json.dumps({
                "UtcTime": "2026-12-28T10:01:00Z",
                "Computer": "ws-17",
                "TargetImage": r"C:\Windows\System32\lsass.exe",
                "SourceImage": r"C:\Temp\helper.exe",
                "GrantedAccess": "0x1010",
            }),
            json.dumps({
                "UtcTime": "2026-12-28T10:02:00Z",
                "Computer": "ws-17",
                "Image": r"C:\Windows\System32\net.exe",
                "CommandLine": r"net use \\fileserver\admin$",
            }),
            json.dumps({
                "UtcTime": "2026-12-28T10:03:00Z",
                "Computer": "ws-17",
                "Image": r"C:\Windows\System32\net.exe",
                "CommandLine": "net stop windefend",
            }),
            json.dumps({
                "UtcTime": "2026-12-28T10:04:00Z",
                "Computer": "ws-17",
                "ServiceName": "VSS",
                "StartType": "disabled",
            }),
            json.dumps({
                "UtcTime": "2026-12-28T10:05:00Z",
                "Computer": "ws-17",
                "TargetFilename": r"C:\Users\ops\Documents\CITADEL-CANARY-DO-NOT-ENCRYPT.txt",
                "event": "file_modify",
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    identity.write_text(
        "\n".join([
            json.dumps({
                "TimeGenerated": "2026-12-28T09:00:00Z",
                "UserPrincipalName": "alex@examplecorp.test",
                "OperationName": "User registered security info",
                "ResultType": "success",
                "mfa_method": "app",
                "ipAddress": "203.0.113.10",
                "country": "GB",
            }),
            json.dumps({
                "TimeGenerated": "2026-12-28T09:05:00Z",
                "UserPrincipalName": "alex@examplecorp.test",
                "OperationName": "Add member to role",
                "RoleDisplayName": "Global Administrator",
                "ResultType": "success",
                "ipAddress": "198.51.100.20",
                "country": "US",
            }),
            json.dumps({
                "TimeGenerated": "2026-12-28T08:00:00Z",
                "UserPrincipalName": "blair@examplecorp.test",
                "OperationName": "Sign-in",
                "ResultType": "success",
                "session_id": "sess-old",
                "token_id": "tok-old",
                "device_id": "device-a",
                "ipAddress": "192.0.2.10",
                "country": "GB",
            }),
            json.dumps({
                "TimeGenerated": "2026-12-28T08:30:00Z",
                "UserPrincipalName": "blair@examplecorp.test",
                "OperationName": "Reset password",
                "ResultType": "success",
            }),
            json.dumps({
                "TimeGenerated": "2026-12-28T08:45:00Z",
                "UserPrincipalName": "blair@examplecorp.test",
                "OperationName": "Sign-in",
                "ResultType": "success",
                "session_id": "sess-old",
                "token_id": "tok-old",
                "device_id": "device-b",
                "ipAddress": "192.0.2.88",
                "country": "GB",
            }),
            json.dumps({
                "TimeGenerated": "2026-12-28T09:10:00Z",
                "UserPrincipalName": "casey@examplecorp.test",
                "OperationName": "Disable account",
                "ResultType": "success",
            }),
            json.dumps({
                "TimeGenerated": "2026-12-28T09:20:00Z",
                "UserPrincipalName": "casey@examplecorp.test",
                "OperationName": "Sign-in",
                "ResultType": "success",
                "account_state": "disabled",
                "session_id": "sess-casey",
                "ipAddress": "192.0.2.40",
                "country": "GB",
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    network.write_text(
        "\n".join([
            json.dumps({
                "ts": "2026-12-28T10:06:00Z",
                "host": "ws-17",
                "QueryName": ("a" * 48) + "tunnel.example.test",
                "QueryType": "TXT",
            }),
            json.dumps({
                "ts": "2026-12-28T10:06:10Z",
                "host": "ws-17",
                "event": "http",
                "dst_host": "updates.example.test",
                "path": "/beacon",
                "method": "GET",
                "dst_ip": "203.0.113.77",
            }),
            json.dumps({
                "ts": "2026-12-28T10:06:20Z",
                "host": "ws-17",
                "event": "http",
                "dst_host": "updates.example.test",
                "path": "/beacon",
                "method": "GET",
                "dst_ip": "198.51.100.77",
            }),
            json.dumps({
                "ts": "2026-12-28T10:06:30Z",
                "host": "ws-17",
                "event": "http",
                "dst_host": "updates.example.test",
                "path": "/beacon",
                "method": "GET",
                "dst_ip": "192.0.2.77",
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    ip_only.write_text(
        json.dumps({
            "TimeGenerated": "2026-12-28T11:00:00Z",
            "UserPrincipalName": "drew@examplecorp.test",
            "OperationName": "Sign-in",
            "ResultType": "success",
            "ipAddress": "203.0.113.200",
            "country": "ZZ",
            "device_id": "device-drew",
        }) + "\n",
        encoding="utf-8",
    )
    csv_host = root / "host-export.csv"
    csv_host.write_text(
        "Computer,CommandLine,Image\n"
        "ws-18,notepad.exe C:\\notes.txt,C:\\Windows\\System32\\notepad.exe\n",
        encoding="utf-8",
    )
    return {
        "host": host,
        "identity": identity,
        "network": network,
        "ip_only": ip_only,
        "csv": csv_host,
    }


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="keystone-ingest-") as tmp:
        root = Path(tmp)
        fixtures = _write_fixture_tree(root)
        records = ingest_paths([fixtures["host"], fixtures["identity"], fixtures["network"], fixtures["csv"]])
        channels = {record["channel"] for record in records}
        assert channels == {"host", "identity", "network"}, channels
        assert any(record.get("CommandLine") for record in records if record["channel"] == "host")
        alerts = evaluate(records)
        techniques = {alert["technique"] for alert in alerts}
        expected = {"T1490", "T1003.001", "T1021", "T1562", "T1489", "T1486", "T1071", "T1071.004", "IDENTITY"}
        missing = expected - techniques
        assert not missing, f"missing detections from ingested operator logs: {sorted(missing)}; got {sorted(techniques)}"

        empty_alerts = evaluate([])
        assert empty_alerts == [], empty_alerts

        ip_only = ingest_paths([fixtures["ip_only"]], default_channel="identity")
        ip_alerts = evaluate(ip_only)
        assert ip_alerts == [], f"IP/country-only sign-in must not alert: {ip_alerts}"
        assert all(record.get("src_ip") for record in ip_only)
        assert all(record.get("country") for record in ip_only)

        # Destination IP changed across the three HTTP records; detection still fired on host + name.
        http_alerts = [alert for alert in alerts if alert["technique"] == "T1071"]
        assert http_alerts, "repeated connections to a destination name should alert even when the IP changes"

        out = root / "ingested.jsonl"
        write_jsonl(out, records)
        reloaded = ingest_paths([out])
        assert len(reloaded) == len(records)

        pack = write_evidence_pack(root / "evidence-pack", records, [fixtures["host"], fixtures["identity"], fixtures["network"]], alerts)
        assert (pack / "ingested.jsonl").exists()
        assert (pack / "sources.sha256.json").exists()
        sources = json.loads((pack / "sources.sha256.json").read_text())
        assert sources
        assert all(len(digest) == 64 for digest in sources.values())

        print(
            f"[PASS] ingest self-test read host/identity/network operator logs "
            f"({len(records)} records), fired {len(alerts)} detections, "
            "ignored IP/country-only sign-in, wrote a normalized JSONL store, "
            "and hashed source logs into an evidence pack"
        )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="Run offline ingest and detection checks")
    parser.add_argument("--host", action="append", default=[], help="Host/EDR log file or directory")
    parser.add_argument("--identity", action="append", default=[], help="Identity/IdP log file or directory")
    parser.add_argument("--network", action="append", default=[], help="Network/DNS/proxy log file or directory")
    parser.add_argument("--logs-dir", action="append", default=[], help="Directory or file of mixed operator logs")
    parser.add_argument("--out", type=Path, help="Write normalized JSONL records")
    parser.add_argument("--pack", type=Path, help="Write an evidence pack directory for later WORM retention")
    parser.add_argument("--detect", action="store_true", help="Evaluate ingested records and print alerts")
    args = parser.parse_args()
    if args.self_test:
        return run_self_test()

    records: list[dict] = []
    source_paths: list[str] = []
    if args.host:
        records.extend(ingest_paths(args.host, default_channel="host"))
        source_paths.extend(args.host)
    if args.identity:
        records.extend(ingest_paths(args.identity, default_channel="identity"))
        source_paths.extend(args.identity)
    if args.network:
        records.extend(ingest_paths(args.network, default_channel="network"))
        source_paths.extend(args.network)
    if args.logs_dir:
        records.extend(ingest_paths(args.logs_dir))
        source_paths.extend(args.logs_dir)
    if not records and not (args.host or args.identity or args.network or args.logs_dir):
        parser.print_help()
        return 2

    counts = {channel: sum(1 for record in records if record["channel"] == channel) for channel in CHANNELS}
    print(
        f"ingested {len(records)} record(s): "
        f"host={counts['host']} identity={counts['identity']} network={counts['network']}"
    )
    alerts = evaluate(records) if (args.detect or args.pack) else []
    if args.out:
        write_jsonl(args.out, records)
        print(f"wrote {args.out}")
    if args.pack:
        write_evidence_pack(args.pack, records, source_paths, alerts)
        print(f"wrote evidence pack {args.pack}")
        print("retain it with: python3 worm_vault.py retain-evidence --source PACK --prefix PREFIX")
    if args.detect:
        if not alerts:
            print("no detections from ingested records")
        for alert in alerts:
            print(format_alert(alert))
        print(
            "limits: this evaluation does not locate an attacker, and it does not "
            "treat IP, country, or file hash as a detection key"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
