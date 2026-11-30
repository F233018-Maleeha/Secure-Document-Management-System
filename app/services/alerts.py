"""Rule-based suspicious-activity detection over the audit trail.

Helps an investigator separate legitimate access from suspicious activity
(manual Part 1 §5.5).  Each rule is simple and explainable on purpose.
"""
from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuditLog


def _ts(minutes_ago: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _group(rows, keyfn):
    groups: dict = defaultdict(list)
    for r in rows:
        groups[keyfn(r)].append(r)
    return groups


def _alert(severity, rule, who, rows, description):
    return {"severity": severity, "rule": rule, "subject": who, "count": len(rows),
            "first_seen": rows[0].timestamp, "last_seen": rows[-1].timestamp,
            "sample_seqs": [r.seq for r in rows[:10]], "description": description}


def compute_alerts(db: Session, window_minutes: int = 24 * 60) -> list[dict]:
    rows = db.execute(select(AuditLog).where(AuditLog.timestamp >= _ts(window_minutes))
                      .order_by(AuditLog.seq)).scalars().all()
    alerts: list[dict] = []

    # 1. Brute force / password spraying: many failed logins per username or IP.
    failed = [r for r in rows if r.action == "auth.login_failed"]
    for (ip,), grp in _group(failed, lambda r: (r.ip,)).items():
        if len(grp) >= 5:
            alerts.append(_alert("high", "brute_force_ip", f"ip {ip}", grp,
                                 f"{len(grp)} failed logins from one address"))
    for who, grp in _group(failed, lambda r: json.loads(r.details or "{}").get("username")).items():
        if who and len(grp) >= 3:
            alerts.append(_alert("medium", "failed_logins_user", f"username {who}", grp,
                                 f"{len(grp)} failed logins for one account"))
    for r in rows:
        if r.action == "auth.account_locked":
            alerts.append(_alert("high", "account_locked", f"user {r.actor_name}", [r],
                                 "Account locked after repeated failures"))

    # 2. Probing / IDOR: repeated access denials by the same user.
    denied = [r for r in rows if r.action == "access.denied"]
    for actor, grp in _group(denied, lambda r: r.actor_name).items():
        not_found = sum(1 for r in grp if json.loads(r.details).get("reason") == "not_found")
        if len(grp) >= 3:
            sev = "high" if not_found >= 3 else "medium"
            alerts.append(_alert(sev, "repeated_access_denied", f"user {actor}", grp,
                                 f"{len(grp)} denied document requests ({not_found} for non-existent IDs "
                                 "– possible identifier manipulation)"))

    # 3. Access attempts after revocation / expiry.
    after_revoke = [r for r in denied if json.loads(r.details).get("reason") in ("grant_revoked", "grant_expired")]
    for actor, grp in _group(after_revoke, lambda r: r.actor_name).items():
        alerts.append(_alert("medium", "access_after_revocation", f"user {actor}", grp,
                             "Tried to use a revoked or expired permission"))

    # 4. Any integrity failure is critical.
    integ = [r for r in rows if r.action == "doc.integrity_failure"]
    for target, grp in _group(integ, lambda r: r.target_id).items():
        alerts.append(_alert("critical", "integrity_failure", f"document {target}", grp,
                             "Stored document failed integrity verification – possible tampering"))

    # 5. Mass download / exfiltration: >= 20 downloads by one user within 10 minutes.
    downloads = [r for r in rows if r.action == "doc.download"]
    for actor, grp in _group(downloads, lambda r: r.actor_name).items():
        for i in range(len(grp)):
            window = [g for g in grp[i:] if g.timestamp <= _shift(grp[i].timestamp, 10)]
            if len(window) >= 20:
                alerts.append(_alert("high", "mass_download", f"user {actor}", window,
                                     f"{len(window)} downloads within 10 minutes"))
                break

    # 6. CSRF failures / admin-area probing by non-admins.
    for r in rows:
        if r.action == "security.csrf_failed":
            alerts.append(_alert("medium", "csrf_failure", f"user {r.actor_name}", [r], "Request without valid CSRF token"))
    admin_probe = [r for r in denied if json.loads(r.details).get("reason") == "not_admin"]
    for actor, grp in _group(admin_probe, lambda r: r.actor_name).items():
        alerts.append(_alert("medium", "admin_area_probe", f"user {actor}", grp,
                             "Non-admin tried to call administrator endpoints"))

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    alerts.sort(key=lambda a: a["last_seen"], reverse=True)  # newest first...
    alerts.sort(key=lambda a: order[a["severity"]])  # ...within each severity (stable sort)
    return alerts


def _shift(ts: str, minutes: int) -> str:
    dt = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ") + timedelta(minutes=minutes)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
