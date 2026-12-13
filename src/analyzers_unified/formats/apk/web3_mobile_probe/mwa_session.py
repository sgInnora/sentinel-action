"""Solana Mobile Wallet Adapter (MWA) protocol session.

Productizes the Jupiter-engagement research script ``scripts/web3_research/mwa_v4.py``.
The cryptographic core (secp256r1 ECDH + HKDF + AES-128-GCM) was verified end-to-end
on a real Pixel 9 Pro against Jupiter Mobile (captured a 64-byte ed25519 silent
``sign_messages`` signature).

Design:
- ``MWASession`` is a pure-crypto, device-free object (deterministic, unit-testable).
  It performs the dApp side of the MWA ``associate/local`` handshake and the
  encrypted-session framing.
- The on-device WebSocket transport (``adb`` + ``websockets``) is intentionally NOT
  imported at module load (``websockets`` is an optional dependency) so this module
  imports and unit-tests without a device or that package.

Protocol reference (reversed from Jupiter ``b.java`` / ``b09.java`` + MWA spec v2):
- Two secp256r1 keypairs: Qa = association key (URL + HKDF salt), Qd = ephemeral ECDH.
- HELLO_REQ = X9.62(Qd)(65) || P1363 ECDSA-SHA256 signature over X9.62(Qd) (64) = 129 B.
- session key = HMAC-SHA256(salt=X9.62(Qa), IKM=ecdh_secret) -> PRK;
  key = HMAC-SHA256(PRK, 0x01)[:16]  (AES-128).
- frame = seqnum(4 BE, used as AAD) || IV(12) || AES-128-GCM(ct || tag(16)).
"""

from __future__ import annotations

import base64
import os
import struct
from dataclasses import dataclass, field
from typing import List

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


_CURVE = ec.SECP256R1()
_X962_LEN = 65  # uncompressed secp256r1 point
_HELLO_REQ_LEN = 129  # 65 (Qd pubkey) + 64 (P1363 signature)


class MWASessionError(Exception):
    """Raised on MWA protocol / framing errors."""


def _x962(public_key: ec.EllipticCurvePublicKey) -> bytes:
    return public_key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def build_local_association_uri(association_b64url: str, port: int) -> str:
    """Build a local-association intent URI for the wallet.

    Two hard-won correctness rules from the Jupiter engagement are baked in:

    1. The path MUST end with ``v1/associate/local`` — the wallet's
       ``LocalAssociationUri`` parser checks ``uri.getPath().endsWith("v1/associate/local")``.
       Using ``solana-wallet://v1/...`` makes ``v1`` the *host* (path becomes
       ``/associate/local``) and the wallet falls back to the unsupported
       RemoteAssociationUri path. We therefore emit ``//localhost/v1/...``.
    2. The port MUST be in the ephemeral range [49152, 65535] (wallet-side check).

    When passing the returned URI through ``adb shell am start -d <uri>``, callers
    MUST single-quote it on the device shell — the ``&`` before ``port=`` is
    otherwise treated as a command separator and the port is silently dropped.
    """
    if not 49152 <= port <= 65535:
        raise MWASessionError(f"port {port} outside ephemeral range 49152-65535")
    return (
        f"solana-wallet://localhost/v1/associate/local?association={association_b64url}&port={port}"
    )


@dataclass
class MWASession:
    """dApp-side MWA local-association session (pure crypto, no device).

    Usage::

        s = MWASession()
        uri = s.association_uri(port=49327)  # launch the wallet with this intent
        s.send_hello()  # -> bytes to send over the socket
        s.derive_session_key(wallet_pubkey_x962)  # from the HELLO_RSP first 65 bytes
        frame = s.encrypt(b'{"jsonrpc":...}')  # encrypted request
        plaintext = s.decrypt(frame)  # encrypted response
    """

    _qa: ec.EllipticCurvePrivateKey = field(default_factory=lambda: ec.generate_private_key(_CURVE))
    _qd: ec.EllipticCurvePrivateKey = field(default_factory=lambda: ec.generate_private_key(_CURVE))
    _session_key: bytes | None = field(default=None, init=False)
    _seq_send: int = field(default=0, init=False)
    _seq_recv: int = field(default=0, init=False)

    # ── association ────────────────────────────────────────────────────────────

    @property
    def association_pubkey_x962(self) -> bytes:
        return _x962(self._qa.public_key())

    @property
    def association_b64url(self) -> str:
        return base64.urlsafe_b64encode(self.association_pubkey_x962).decode().rstrip("=")

    def association_uri(self, port: int) -> str:
        return build_local_association_uri(self.association_b64url, port)

    # ── handshake ──────────────────────────────────────────────────────────────

    def send_hello(self) -> bytes:
        """Build HELLO_REQ = X9.62(Qd)(65) || P1363 ECDSA-SHA256(sign Qa over X9.62(Qd))(64)."""
        qd_pub = _x962(self._qd.public_key())
        der_sig = self._qa.sign(qd_pub, ec.ECDSA(hashes.SHA256()))
        r, s = asym_utils.decode_dss_signature(der_sig)
        p1363 = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        hello = qd_pub + p1363
        if len(hello) != _HELLO_REQ_LEN:  # pragma: no cover - defensive
            raise MWASessionError(f"HELLO_REQ length {len(hello)} != {_HELLO_REQ_LEN}")
        return hello

    def derive_session_key(self, wallet_pubkey_x962: bytes) -> bytes:
        """Derive the AES-128 session key from the wallet's X9.62 public key (HELLO_RSP[:65])."""
        if len(wallet_pubkey_x962) != _X962_LEN:
            raise MWASessionError(f"wallet pubkey length {len(wallet_pubkey_x962)} != {_X962_LEN}")
        try:
            wallet_pub = ec.EllipticCurvePublicKey.from_encoded_point(_CURVE, wallet_pubkey_x962)
        except ValueError as exc:
            raise MWASessionError(f"invalid wallet public key: {exc}") from exc
        ecdh_secret = self._qd.exchange(ec.ECDH(), wallet_pub)
        self._session_key = self._hkdf(ecdh_secret)
        return self._session_key

    def _hkdf(self, ecdh_secret: bytes) -> bytes:
        # PRK = HMAC-SHA256(salt = X9.62(Qa), IKM = ecdh_secret)
        h1 = hmac.HMAC(self.association_pubkey_x962, hashes.SHA256())
        h1.update(ecdh_secret)
        prk = h1.finalize()
        # OKM = HMAC-SHA256(PRK, 0x01)[:16]  (info empty, single block, AES-128)
        h2 = hmac.HMAC(prk, hashes.SHA256())
        h2.update(b"\x01")
        return h2.finalize()[:16]

    @property
    def is_established(self) -> bool:
        return self._session_key is not None

    # ── encrypted framing ────────────────────────────────────────────────────────

    def encrypt(self, plaintext: bytes) -> bytes:
        """Encrypt a payload into an MWA frame: seqnum(4 BE) || IV(12) || AESGCM(ct||tag)."""
        if self._session_key is None:
            raise MWASessionError("session key not derived; call derive_session_key first")
        self._seq_send += 1
        seq = struct.pack(">I", self._seq_send)
        iv = os.urandom(12)
        ct = AESGCM(self._session_key).encrypt(iv, plaintext, seq)
        return seq + iv + ct

    def decrypt(self, frame: bytes) -> bytes:
        """Decrypt an MWA frame. IV = frame[4:16], AAD = frame[0:4] (seqnum), ct = frame[16:]."""
        if self._session_key is None:
            raise MWASessionError("session key not derived; call derive_session_key first")
        if len(frame) < 16 + 16:  # seqnum+iv + at least the GCM tag
            raise MWASessionError(f"frame too short: {len(frame)} bytes")
        seq, iv, ct = frame[:4], frame[4:16], frame[16:]
        self._seq_recv += 1
        try:
            return AESGCM(self._session_key).decrypt(iv, ct, seq)
        except Exception as exc:  # InvalidTag etc.
            raise MWASessionError(f"frame decryption failed: {exc}") from exc

    # ── JSON-RPC convenience ─────────────────────────────────────────────────────

    @staticmethod
    def sign_messages_params(addresses_b64: List[str], payloads_b64: List[str]) -> dict:
        """Build MWA sign_messages params (addresses + base64 payloads)."""
        return {"addresses": addresses_b64, "payloads": payloads_b64}
