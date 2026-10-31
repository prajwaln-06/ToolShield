"""Ed25519 signing and verification (PPT-08/09/10/13).

The private key lives under the operator keys root, outside every container
mount and untrusted workspace (PassportPaths.validate_protected). On Windows the
key file is given a restrictive ACL (owner-only) via icacls; Unix mode 0600 is
also set. Signing covers the canonical body (every immutable field except the
signature). Approval is by the full canonical draft digest only (PPT-08).
"""
from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

from toolshield.passport import canonical, config
from toolshield.passport.models import PassportBody, SignedPassport


class SigningError(RuntimeError):
    pass


def _current_user_principal() -> str | None:
    """Resolve the current identity for icacls, preferring the SID.

    A bare ``USERNAME`` can fail to resolve to the process token's owner on some
    hosts (observed on M4's machine, where the key then became unreadable). The
    SID is unambiguous and host-independent; ``DOMAIN\\USER`` and the bare name
    are name-based fallbacks."""
    try:
        out = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"],
                             capture_output=True, text=True, timeout=10)
        if out.returncode == 0 and out.stdout.strip():
            parts = [p.strip().strip('"') for p in out.stdout.strip().splitlines()[-1].split(",")]
            if len(parts) >= 2 and parts[1].upper().startswith("S-1-"):
                return "*" + parts[1]
    except (OSError, subprocess.SubprocessError):
        pass
    user = os.environ.get("USERNAME") or os.environ.get("USER")
    domain = os.environ.get("USERDOMAIN")
    if user and domain:
        return f"{domain}\\{user}"
    return user or None


def _restrict_acl(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    if os.name != "nt":
        return
    principal = _current_user_principal()
    if not principal:
        return
    # Owner-only, but applied grant-FIRST: grant the current identity explicit
    # full control, then strip inheritance (an explicit ACE survives the strip).
    # This ordering guarantees the owner never loses read access — the failure
    # mode when a possibly-unresolved name was granted *after* inheritance was
    # already removed, leaving no ACE for the current user.
    grant = subprocess.run(["icacls", str(path), "/grant:r", f"{principal}:F"],
                           capture_output=True, text=True)
    if grant.returncode != 0 and principal.startswith("*"):
        name = os.environ.get("USERNAME") or os.environ.get("USER")
        if name:
            subprocess.run(["icacls", str(path), "/grant:r", f"{name}:F"], capture_output=True, text=True)
    subprocess.run(["icacls", str(path), "/inheritance:r"], capture_output=True, text=True)


@dataclass
class KeyInfo:
    key_id: str
    public_key_hex: str


class Signer:
    def __init__(self, paths: config.PassportPaths | None = None):
        self.paths = paths or config.PassportPaths()
        self.paths.validate_protected()

    def _key_path(self) -> Path:
        return self.paths.keys / "passport-ed25519.key"

    def _pub_path(self) -> Path:
        return self.paths.keys / "passport-ed25519.pub"

    def ensure_key(self) -> KeyInfo:
        self.paths.keys.mkdir(parents=True, exist_ok=True)
        key_path = self._key_path()
        if not key_path.is_file():
            private = Ed25519PrivateKey.generate()
            raw = private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                        serialization.NoEncryption())
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
            _restrict_acl(key_path)
            pub = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            key_id = "k-" + canonical.digest({"pub": pub.hex()})[7:7 + 16]
            self._pub_path().write_text(json.dumps({"key_id": key_id, "public_key_hex": pub.hex()},
                                                   indent=2, sort_keys=True), encoding="utf-8")
        return self.key_info()

    def key_info(self) -> KeyInfo:
        data = json.loads(self._pub_path().read_text("utf-8"))
        return KeyInfo(key_id=data["key_id"], public_key_hex=data["public_key_hex"])

    def _private(self) -> Ed25519PrivateKey:
        raw = self._key_path().read_bytes()
        if len(raw) != 32:
            raise SigningError("signing key is malformed")
        return Ed25519PrivateKey.from_private_bytes(raw)

    def draft_digest(self, body: PassportBody) -> str:
        return canonical.digest(body.model_dump(by_alias=True))

    def sign(self, body: PassportBody, *, expected_draft_digest: str) -> SignedPassport:
        """Sign only after re-confirming the exact draft digest (PPT-08). Any
        field change produces a different digest and this fails closed."""
        if not canonical.is_full_digest(expected_draft_digest):
            raise SigningError("approval requires the full canonical draft digest, not a prefix")
        info = self.key_info()
        if body.key_id != info.key_id:
            raise SigningError("passport body key_id does not match the signing key")
        payload = canonical.dumps(body.model_dump(by_alias=True))
        if canonical.digest(body.model_dump(by_alias=True)) != expected_draft_digest:
            raise SigningError("draft digest changed since approval; refusing to sign")
        signature = self._private().sign(payload)
        return SignedPassport(body=body, signature_alg="ed25519", signature=signature.hex())


def verify(passport: SignedPassport, *, public_key_hex: str, trusted_key_id: str) -> None:
    """Fail closed on any inconsistency (PPT-13). Does not check expiry/registry
    status; the registry does that with the clock."""
    if passport.body.key_id != trusted_key_id:
        raise SigningError("passport was signed by an untrusted key id")
    info_pub = bytes.fromhex(public_key_hex)
    derived = "k-" + canonical.digest({"pub": info_pub.hex()})[7:7 + 16]
    if derived != trusted_key_id:
        raise SigningError("public key does not match the trusted key id")
    public = Ed25519PublicKey.from_public_bytes(info_pub)
    payload = canonical.dumps(passport.body.model_dump(by_alias=True))
    try:
        public.verify(bytes.fromhex(passport.signature), payload)
    except InvalidSignature:
        raise SigningError("passport signature is invalid") from None
