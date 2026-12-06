"""
Authentication + role-based access control.

Passwords are hashed with bcrypt (from the Streamlit project). The permission
model is the FastAPI project's role hierarchy (viewer < analyst < admin) plus
an explicit per-action permission map (config.PERMISSIONS), so the UI and the
server-side guards agree on exactly who may do what.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

import bcrypt

from nids import config, db


def login(email: str, password: str) -> Optional[Dict[str, Any]]:
    """Return the user dict on valid credentials, else None."""
    u = db.get_user(email)
    if not u:
        return None
    try:
        ok = bcrypt.checkpw(password.encode(), u["password_hash"].encode())
    except (ValueError, AttributeError):
        return None
    return dict(u) if ok else None


def can(user: Optional[Dict[str, Any]], action: str) -> bool:
    """Server-side permission check for an action."""
    if not user:
        return False
    allowed = config.PERMISSIONS.get(action)
    if allowed is None:
        return False
    return user.get("role") in allowed


def role_at_least(user: Optional[Dict[str, Any]], minimum: str) -> bool:
    """True if the user's role is at least `minimum` in the hierarchy."""
    if not user:
        return False
    return config.ROLE_ORDER.get(user.get("role"), -1) >= config.ROLE_ORDER.get(minimum, 99)
