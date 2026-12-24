"""
Bearer-token authentication.

HARNESS_TOKENS holds one entry per person or system, separated by commas:

    name:role[+role]:sha256-of-token

Roles: caller (submit work), approver (decide approvals), auditor (read the log).
Only hashes are configured. With no tokens configured, every protected
endpoint refuses the request.

Create a token:
    python -m harness.auth jane approver+auditor
"""
from __future__ import annotations
import hashlib
import hmac
import os
import secrets
import sys
from dataclasses import dataclass
from typing import FrozenSet, List, Optional, Tuple

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

ROLES = frozenset({"caller", "approver", "auditor"})
_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class Principal:
    name: str
    roles: FrozenSet[str]


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def load_principals(raw: Optional[str] = None) -> List[Tuple[str, Principal]]:
    """Parse HARNESS_TOKENS. A malformed entry raises rather than being skipped."""
    raw = os.getenv("HARNESS_TOKENS", "") if raw is None else raw
    principals = []
    for entry in filter(None, (e.strip() for e in raw.split(","))):
        parts = entry.split(":")
        if len(parts) != 3 or not parts[0]:
            raise ValueError("HARNESS_TOKENS entries must look like name:role:sha256")
        name, role_text, digest = parts
        roles = frozenset(role_text.split("+"))
        if not roles <= ROLES:
            raise ValueError(f"Unknown role for '{name}': {sorted(roles - ROLES)}")
        if len(digest) != 64 or set(digest.lower()) - set("0123456789abcdef"):
            raise ValueError(f"'{name}' does not have a SHA-256 token hash")
        principals.append((digest.lower(), Principal(name, roles)))
    return principals


def authenticate(token: str) -> Optional[Principal]:
    digest = hash_token(token)
    for expected, principal in load_principals():
        if hmac.compare_digest(digest, expected):
            return principal
    return None


def require_role(role: str):
    """FastAPI dependency: 401 without a valid token, 403 without the role."""

    def dependency(
        credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
    ) -> Principal:
        principal = authenticate(credentials.credentials) if credentials else None
        if principal is None:
            raise HTTPException(
                status_code=401,
                detail="A valid bearer token is required.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if role not in principal.roles:
            raise HTTPException(status_code=403, detail=f"The '{role}' role is required.")
        return principal

    return dependency


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit("Usage: python -m harness.auth <name> <role[+role]>")
    token = secrets.token_urlsafe(32)
    entry = f"{sys.argv[1]}:{sys.argv[2]}:{hash_token(token)}"
    load_principals(entry)
    print(f"Token (shown once): {token}")
    print(f"HARNESS_TOKENS entry: {entry}")


if __name__ == "__main__":
    main()
