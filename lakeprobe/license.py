# Copyright (c) 2026 LakeProbe (https://lakeprobe.dev)
# Licensed under the LakeProbe Source-Available License v1.0 (see LICENSE).

"""Self-contained Ed25519 offline license verification for LakeProbe (LP1.<payload>.<sig>)."""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# Embedded Ed25519 public key (32-byte raw public key, base64url encoded).
# Private key stays exclusively in the Polar.sh -> Cloudflare Worker webhook signer.
DEFAULT_PUBLIC_KEY_B64 = "C2OXpOB7es8CHoqDBOvlxS8dK4chn2oN4CRNnScQcTA"


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


@dataclass
class LicenseStatus:
    valid: bool
    tier: str  # "free" | "solo" | "team" | "org"
    seats: int
    email: str
    order_id: str
    issued_at: str
    expires_at: str = ""
    error: Optional[str] = None
    source: str = "none"

    @property
    def is_pro(self) -> bool:
        return self.valid and self.tier in {"solo", "team", "org"}


def get_default_license_path() -> Path:
    return Path.home() / ".config" / "lakeprobe" / "license.lic"


def verify_license_token(
    token: str,
    public_key_b64: Optional[str] = None,
) -> LicenseStatus:
    """Verify an LP1.<payload_b64u>.<sig_b64u> license token 100% offline."""
    token = (token or "").strip()
    if not token:
        return LicenseStatus(
            valid=False,
            tier="free",
            seats=0,
            email="",
            order_id="",
            issued_at="",
            error="No license key provided (running in Free Lite mode).",
        )

    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "LP1":
        return LicenseStatus(
            valid=False,
            tier="free",
            seats=0,
            email="",
            order_id="",
            issued_at="",
            error="Malformed license key (expected LP1.<payload>.<sig>).",
        )

    _, payload_b64, sig_b64 = parts
    pub_b64 = (
        public_key_b64
        or os.environ.get("LAKEPROBE_PUBLIC_KEY_B64")
        or DEFAULT_PUBLIC_KEY_B64
    )

    try:
        pub_bytes = _b64u_decode(pub_b64)
        pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        sig_bytes = _b64u_decode(sig_b64)
        signing_input = f"LP1.{payload_b64}".encode("utf-8")
        pub_key.verify(sig_bytes, signing_input)
        payload = json.loads(_b64u_decode(payload_b64).decode("utf-8"))
    except (InvalidSignature, ValueError, json.JSONDecodeError) as exc:
        return LicenseStatus(
            valid=False,
            tier="free",
            seats=0,
            email="",
            order_id="",
            issued_at="",
            error=f"Invalid license signature or payload: {exc}",
        )

    tier = str(payload.get("tier", "solo")).lower()
    if tier not in {"solo", "team", "org"}:
        return LicenseStatus(
            valid=False,
            tier="free",
            seats=0,
            email="",
            order_id="",
            issued_at="",
            error=f"Unknown license tier: {tier}",
        )

    expires_at = str(payload.get("expires_at") or "").strip()
    if expires_at:
        try:
            exp_dt = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        except ValueError as exc:
            return LicenseStatus(
                valid=False,
                tier="free",
                seats=0,
                email="",
                order_id="",
                issued_at=str(payload.get("issued_at", "")),
                expires_at=expires_at,
                error=f"Invalid license expires_at timestamp: {exc}",
            )
        if datetime.now(timezone.utc) > exp_dt:
            return LicenseStatus(
                valid=False,
                tier="free",
                seats=0,
                email=str(payload.get("email", "")),
                order_id=str(payload.get("order_id", "")),
                issued_at=str(payload.get("issued_at", "")),
                expires_at=expires_at,
                error=f"Evaluation license expired on {expires_at}. Unlock a perpetual Pro key at https://lakeprobe.dev/#pricing",
            )

    return LicenseStatus(
        valid=True,
        tier=tier,
        seats=int(payload.get("seats", 1)),
        email=str(payload.get("email", "")),
        order_id=str(payload.get("order_id", "")),
        issued_at=str(payload.get("issued_at", "")),
        expires_at=expires_at,
        error=None,
        source="token",
    )


def resolve_license(
    explicit_token: Optional[str] = None,
    public_key_b64: Optional[str] = None,
) -> LicenseStatus:
    """Resolve license from explicit token, LAKEPROBE_LICENSE env var, or ~/.config/lakeprobe/license.lic."""
    if explicit_token:
        st = verify_license_token(explicit_token, public_key_b64)
        st.source = "cli"
        return st

    env_tok = os.environ.get("LAKEPROBE_LICENSE", "").strip()
    if env_tok:
        st = verify_license_token(env_tok, public_key_b64)
        st.source = "env"
        return st

    lic_path = get_default_license_path()
    if lic_path.exists():
        st = verify_license_token(lic_path.read_text(encoding="utf-8"), public_key_b64)
        st.source = str(lic_path)
        return st

    return verify_license_token("", public_key_b64)


def save_license_token(token: str, public_key_b64: Optional[str] = None) -> LicenseStatus:
    st = verify_license_token(token, public_key_b64)
    if not st.valid:
        return st
    lic_path = get_default_license_path()
    lic_path.parent.mkdir(parents=True, exist_ok=True)
    lic_path.write_text(token.strip() + "\n", encoding="utf-8")
    st.source = str(lic_path)
    return st


def public_key_to_b64(pub: Ed25519PublicKey) -> str:
    return _b64u_encode(pub.public_bytes(Encoding.Raw, PublicFormat.Raw))
