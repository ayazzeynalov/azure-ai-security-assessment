import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re

from openpyxl import load_workbook

from legacy import ROOT, prioritizer

HERE = Path(__file__).resolve().parent
HEADERS = ("IDs", "Rules", "Descriptions", "Status", "Comments", "Risk Level", "References")
CONTEXT_FIELDS = ("source_sha256", "service", "rule_id", "environment", "exposure",
                  "business_impact", "context_source")
CONTEXT_VALUES = {
    "environment": {"production", "development", "unknown"},
    "exposure": {"internet", "restricted", "unknown"},
    "business_impact": {"high", "medium", "low", "unknown"},
}


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_protected():
    manifest = json.loads((HERE / "data/protected_files.json").read_text())
    problems = []
    for name, expected in manifest["files"].items():
        path = ROOT / name
        if not path.is_file() or sha256(path) != expected["sha256"]:
            problems.append(name)
    if problems:
        raise ValueError("Protected files changed: " + ", ".join(problems))
    return {"checked": len(manifest["files"]), "changed": 0}


def new_run(stage):
    name = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path = HERE / "results" / f"{name}_{stage}"
    path.mkdir(parents=True, exist_ok=False)
    return path


def write_json(path, value):
    with Path(path).open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, allow_nan=False)
        stream.write("\n")


def read_development_cases(path):
    cases = [json.loads(line) for line in Path(path).read_text().splitlines()]
    seen = set()
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("Invalid case record")
        key = case.get("case_id")
        if (not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,80}", key)
                or key in seen):
            raise ValueError("Invalid case identities")
        if case.get("evidence_kind") not in {"real_azure", "reconstructed", "synthetic"}:
            raise ValueError("Unknown evidence kind")
        refs = case.get("evidence_refs")
        if (not isinstance(refs, list) or not refs
                or not all(isinstance(ref, str) and ref for ref in refs)):
            raise ValueError("Missing case evidence")
        seen.add(key)
    if not cases:
        raise ValueError("No development cases")
    return cases


def read_context(path):
    if path is None:
        return {}
    with Path(path).open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != list(CONTEXT_FIELDS):
            raise ValueError("Unexpected context columns")
        rows = list(reader)
    context = {}
    for row in rows:
        if None in row or any(value is None for value in row.values()):
            raise ValueError("Incomplete context row")
        if not re.fullmatch(r"[0-9a-f]{64}", row["source_sha256"]):
            raise ValueError("Invalid source hash")
        if row["service"] not in prioritizer.SERVICES or not row["rule_id"].strip():
            raise ValueError("Invalid context key")
        for field, values in CONTEXT_VALUES.items():
            if row[field] not in values:
                raise ValueError("Invalid context value: " + field)
        if not row["context_source"].strip():
            raise ValueError("Context source is required")
        key = (row["source_sha256"], row["service"], row["rule_id"])
        if key in context:
            raise ValueError("Duplicate context key")
        context[key] = row
    return context


def resource_alias(line, source_hash, row_id):
    text = line.strip()
    full_id = re.fullmatch(
        r"/subscriptions/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
        r"/resourceGroups/[^/\s]+/providers/[^/\s]+(?:/[^/\s]+/[^/\s]+)+",
        text, flags=re.IGNORECASE,
    )
    # Ambiguous names cannot link findings, even when their strings match.
    identity = text.casefold() if full_id else f"{source_hash}:{row_id}:{text}"
    alias = "asset-" + hashlib.sha256(identity.encode()).hexdigest()[:16]
    return {"alias": alias, "identity_kind": "arm_id" if full_id else "unresolved"}


def inspect_scan(path, evidence_kind, context=None):
    if evidence_kind not in {"real_azure", "reconstructed", "synthetic"}:
        raise ValueError("Unknown evidence kind")
    path = Path(path)
    digest = sha256(path)
    wb = load_workbook(path, read_only=True, data_only=False)
    try:
        for sheet in wb:
            if sheet.title not in prioritizer.SERVICES:
                raise ValueError("Unknown service sheet")
            rows = sheet.iter_rows(values_only=True)
            header = next(rows, ())
            if tuple(header[1:8]) != HEADERS:
                raise ValueError("Unexpected workbook columns")
            for row in rows:
                if not any(value is not None for value in row):
                    continue
                if any(isinstance(v, str) and v.startswith("=") for v in row):
                    raise ValueError("Formula cells are unsupported")
                if len(row) < 8 or not row[1] or not row[2]:
                    raise ValueError("Incomplete finding")
                if row[4] not in {"Yes", "No"} or row[6] not in prioritizer.RISK_RANK:
                    raise ValueError("Unknown status or risk")
    finally:
        wb.close()
    frame = prioritizer.read_scan(path)
    if frame.empty:
        raise ValueError("No checks in workbook")
    if frame.duplicated(["service", "id"]).any():
        raise ValueError("Duplicate rule identity")
    findings = []
    for row in frame.to_dict("records"):
        row_id = f"{row['service']}:{row['id']}"
        resources = [resource_alias(line, digest, row_id)
                     for line in row["comments"].splitlines() if line.strip()]
        supplied = (context or {}).get((digest, row["service"], str(row["id"])))
        fields = {field: supplied[field] if supplied else "unknown" for field in CONTEXT_VALUES}
        findings.append({
            "finding_id": row_id, "service": row["service"], "rule_id": str(row["id"]),
            "title": row["title"], "risk_level": row["risk_level"],
            "observed_status": row["status"], "verification": "unverified",
            "resources": resources, "context": fields,
            "context_source": supplied["context_source"] if supplied else None,
        })
    groups = {}
    for finding in findings:
        if finding["observed_status"] != "No":
            continue
        for resource in finding["resources"]:
            if resource["identity_kind"] == "arm_id":
                groups.setdefault(resource["alias"], set()).add(finding["finding_id"])
    evidence = {"source_name": path.name, "sha256": digest, "evidence_kind": evidence_kind,
                "recorded_at": datetime.now(timezone.utc).isoformat(),
                "scan_time": None, "execution_logs": None, "scan_scope": "unknown",
                "context_scope": "whole finding; homogeneous context must be documented",
                "findings": findings,
                "correlation": {key: sorted(value) for key, value in groups.items()}}
    return frame, evidence


def locate_terminal_records():
    home = Path.home()
    candidates = [home / ".zsh_history", home / ".bash_history"]
    candidates += sorted((home / ".zsh_sessions").glob("*.history*"))
    for folder in (ROOT / "nsg-test", home / "Downloads", home / "Desktop"):
        candidates += list(folder.glob("*.log"))
    inventory = []
    for path in candidates:
        if not path.is_file() or path.stat().st_size > 20_000_000:
            continue
        matches = []
        for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            if re.search(r"azure-assessment|rg-ai-test|\baz network nsg\b|scan_fixed", line):
                # Save locations only; histories may contain secrets or personal data.
                matches.append(number)
        if matches:
            inventory.append({"location": str(path.relative_to(home)), "sha256": sha256(path),
                              "matching_lines": matches,
                              "kind": "command_history" if "history" in path.name else "log_candidate"})
    return {"search_scope": "shell histories and top-level Desktop/Downloads/nsg-test .log files",
            "records": inventory, "stdout_verified": False,
            "limitation": "Command history does not prove execution success or cloud state."}
