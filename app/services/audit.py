"""Tamper-evident audit trail.

Protection layers
-----------------
1. **Append-only triggers** in the database reject UPDATE/DELETE issued
   through any normal connection (including a buggy or compromised app path).
2. **HMAC-SHA256 hash chain**: every entry's MAC covers its own fields *and*
   the previous entry's MAC.  Changing, inserting or deleting a record in the
   middle breaks the chain.  The MAC key (``SDMS_AUDIT_KEY``) is not stored in
   the database, so a DB-level attacker cannot recompute valid MACs.
3. **External head anchor**: after each append the (seq, hash) of the newest
   entry is MAC'd and written to a file outside the database.  This detects
   *truncation* – deleting the most recent records – which a chain alone
   cannot detect.  In production the anchor would be shipped to a separate
   write-once log server / WORM storage.

What is never logged: passwords, session tokens, keys, document contents.
"""
from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select

from app.models import AuditLog
from app.security.crypto import canonical_json, constant_time_equal, hmac_hex

GENESIS = "0" * 64
_FORBIDDEN_DETAIL_KEYS = {"password", "new_password", "current_password", "token", "session",
                          "key", "dek", "kek", "content", "plaintext", "csrf_token"}


@dataclass
class RequestInfo:
    ip: str | None = None
    user_agent: str | None = None


def iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _scrub(details: dict | None) -> dict:
    clean: dict = {}
    for k, v in (details or {}).items():
        if k.lower() in _FORBIDDEN_DETAIL_KEYS:
            continue
        if isinstance(v, str) and len(v) > 300:
            v = v[:300] + "…"
        clean[k] = v
    return clean


class AuditLogger:
    def __init__(self, session_factory, audit_key: bytes, anchor_path: Path):
        self._Session = session_factory
        self._key = audit_key
        self._anchor = Path(anchor_path)
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ hashing
    def _entry_hash(self, fields: dict) -> str:
        return hmac_hex(self._key, b"sdms/v1/audit|" + canonical_json(fields))

    @staticmethod
    def _fields(row: AuditLog) -> dict:
        return {
            "seq": row.seq, "timestamp": row.timestamp, "actor_id": row.actor_id,
            "actor_name": row.actor_name, "action": row.action, "target_type": row.target_type,
            "target_id": row.target_id, "outcome": row.outcome, "ip": row.ip,
            "user_agent": row.user_agent, "details": row.details, "prev_hash": row.prev_hash,
        }

    def _anchor_mac(self, seq: int, entry_hash: str) -> str:
        return hmac_hex(self._key, f"sdms/v1/audit-anchor|{seq}|{entry_hash}".encode())

    def _write_anchor(self, seq: int, entry_hash: str) -> None:
        self._anchor.parent.mkdir(parents=True, exist_ok=True)
        payload = {"seq": seq, "entry_hash": entry_hash, "mac": self._anchor_mac(seq, entry_hash),
                   "written_at": iso_now()}
        tmp = self._anchor.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2))
        os.replace(tmp, self._anchor)

    def read_anchor(self) -> dict | None:
        try:
            return json.loads(self._anchor.read_text())
        except (OSError, ValueError):
            return None

    # ------------------------------------------------------------------ writing
    def record(self, action: str, outcome: str = "success", *, actor=None,
               actor_id: int | None = None, actor_name: str | None = None,
               target_type: str | None = None, target_id: str | None = None,
               details: dict | None = None, req: RequestInfo | None = None) -> AuditLog:
        if actor is not None:
            actor_id, actor_name = actor.id, actor.username
        req = req or RequestInfo()
        with self._lock, self._Session() as s, s.begin():
            last = s.execute(select(AuditLog).order_by(AuditLog.seq.desc()).limit(1)).scalar_one_or_none()
            next_seq = (last.seq + 1) if last else 1
            # If records were removed from the end of the log, continue numbering
            # AFTER the anchored head.  The resulting gap keeps the truncation
            # detectable forever instead of being papered over by new entries.
            anchor = self.read_anchor()
            if anchor and constant_time_equal(self._anchor_mac(int(anchor["seq"]), anchor["entry_hash"]),
                                              anchor.get("mac", "")):
                next_seq = max(next_seq, int(anchor["seq"]) + 1)
            row = AuditLog(
                seq=next_seq,
                timestamp=iso_now(),
                actor_id=actor_id,
                actor_name=actor_name,
                action=action,
                target_type=target_type,
                target_id=str(target_id) if target_id is not None else None,
                outcome=outcome,
                ip=req.ip,
                user_agent=(req.user_agent or "")[:256] or None,
                details=json.dumps(_scrub(details), sort_keys=True, default=str),
                prev_hash=last.entry_hash if last else GENESIS,
            )
            row.entry_hash = self._entry_hash(self._fields(row))
            s.add(row)
        self._write_anchor(row.seq, row.entry_hash)
        return row

    # ---------------------------------------------------------------- verifying
    def verify(self) -> dict:
        issues: list[dict] = []
        with self._Session() as s:
            rows = s.execute(select(AuditLog).order_by(AuditLog.seq)).scalars().all()

        expected_seq, prev = 1, GENESIS
        for r in rows:
            if r.seq != expected_seq:
                issues.append({"seq": r.seq, "problem": "missing_records",
                               "detail": f"records {expected_seq}..{r.seq - 1} were deleted"})
            if not constant_time_equal(r.prev_hash, prev):
                issues.append({"seq": r.seq, "problem": "chain_broken",
                               "detail": "prev_hash does not match the preceding record"})
            if not constant_time_equal(self._entry_hash(self._fields(r)), r.entry_hash):
                issues.append({"seq": r.seq, "problem": "record_modified",
                               "detail": "record content does not match its HMAC"})
            prev, expected_seq = r.entry_hash, r.seq + 1

        head_seq = rows[-1].seq if rows else 0
        anchor = self.read_anchor()
        anchor_ok = True
        if anchor is None:
            if rows:
                anchor_ok = False
                issues.append({"seq": None, "problem": "anchor_missing",
                               "detail": "external head anchor is missing"})
        else:
            mac_ok = constant_time_equal(self._anchor_mac(int(anchor["seq"]), anchor["entry_hash"]),
                                         anchor.get("mac", ""))
            if not mac_ok:
                anchor_ok = False
                issues.append({"seq": None, "problem": "anchor_forged", "detail": "anchor MAC invalid"})
            elif anchor["seq"] > head_seq:
                anchor_ok = False
                issues.append({"seq": head_seq + 1, "problem": "truncated",
                               "detail": f"records {head_seq + 1}..{anchor['seq']} removed from the end of the log"})
            elif anchor["seq"] == head_seq and not constant_time_equal(anchor["entry_hash"], rows[-1].entry_hash):
                anchor_ok = False
                issues.append({"seq": head_seq, "problem": "head_replaced",
                               "detail": "latest record differs from the anchored one"})
            elif anchor["seq"] < head_seq:
                anchor_ok = False
                issues.append({"seq": anchor["seq"] + 1, "problem": "unanchored_records",
                               "detail": "records exist beyond the anchored head (written outside the app)"})

        return {
            "valid": not issues,
            "total_records": len(rows),
            "head_seq": head_seq,
            "anchor_seq": anchor["seq"] if anchor else None,
            "anchor_ok": anchor_ok,
            "issues": issues,
            "message": "Audit log intact" if not issues else f"Tampering detected ({len(issues)} issue(s))",
        }


def audit_to_dict(r: AuditLog) -> dict:
    try:
        details = json.loads(r.details or "{}")
    except ValueError:
        details = {"raw": r.details}
    return {
        "seq": r.seq, "timestamp": r.timestamp, "actor_id": r.actor_id, "actor_name": r.actor_name,
        "action": r.action, "target_type": r.target_type, "target_id": r.target_id,
        "outcome": r.outcome, "ip": r.ip, "user_agent": r.user_agent, "details": details,
        "prev_hash": r.prev_hash, "entry_hash": r.entry_hash,
    }
