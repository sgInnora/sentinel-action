"""MWAProbeClient (P4-2) — automated Solana MWA sign-test + deeplink triggers.

Wires the Phase-1/4 building blocks into a fully automated MWA signing probe:

  1. deeplink_navigate — fire the V7 association intent (or V8 swap deeplink) via
     ``adb shell am start``. Jupiter ground truth: ``am start -a VIEW -d
     "solana-wallet://v1/associate/local?port=..."`` launches SolanaExternalConnectActivity
     (V7: exported, no caller check).
  2. MWA handshake — over an injectable transport: send HELLO_REQ (MWASession.send_hello),
     receive HELLO_RSP, derive the AES-128 session key (MWASession crypto from P1-1).
  3. sign request — encrypt a sign_messages JSON frame, send, receive + decrypt the response.
  4. auto-confirm — drive the on-device Confirm/Approve dialog via the P4-1 LLMUIDriver
     (accessibility-first) so the sign test needs no manual tap.

The transport + driver + runner are INJECTABLE, so the full crypto round-trip is unit-
tested against a self-consistent fake wallet (same MWASession crypto) — no device/wallet.
Anti-deception: backend_status is "real" only when a genuine handshake completed; a
deeplink-only or failed run is honestly "unavailable", never a faked signature.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from .mwa_session import MWASession


logger = logging.getLogger(__name__)


# Transport: minimal binary WebSocket-like interface (send/recv bytes), duck-typed.
# A real transport (websocket-client) or a test fake just needs these three methods.
class MWATransport:
    def send(self, data: bytes) -> None:
        raise NotImplementedError

    def recv(self, timeout: float = 10.0) -> bytes:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError


Runner = Callable[[List[str], int], Any]


def _default_runner(args: List[str], timeout: int) -> Any:
    import subprocess

    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def deeplink_navigate(
    serial: str, uri: str, runner: Optional[Runner] = None, adb: str = "adb", timeout: int = 15
) -> bool:
    """Fire an ACTION_VIEW intent for ``uri`` (V7 association / V8 swap deeplink)."""
    run = runner or _default_runner
    cp = run(
        [adb, "-s", serial, "shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", uri],
        timeout,
    )
    out = f"{getattr(cp, 'stdout', '')}{getattr(cp, 'stderr', '')}"
    return getattr(cp, "returncode", 1) == 0 and "Error" not in out


def build_swap_deeplink(buy_mint: str, sell_mint: str, scheme: str = "jupiter") -> str:
    """V8 swap deeplink. NOTE: Jupiter's SwapDeeplinkHandler is registered under the
    ``jupiter`` scheme (SwapDeeplinkHandler_Registration: Pair("swap","jupiter")), NOT
    ``solana-wallet`` (that scheme is the V7 MWA association only). Real-device confirmed:
    ``jupiter://swap?buy=BONK&sell=SOL`` prefills the Swap UI (mints stored unchecked)."""
    return f"{scheme}://swap?buy={buy_mint}&sell={sell_mint}"


@dataclass
class MWAProbeResult:
    ok: bool = False
    handshake: bool = False
    signed_response: Optional[str] = None
    confirm_driven: bool = False
    detail: str = ""
    steps: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "handshake": self.handshake,
            "signed_response": self.signed_response,
            "confirm_driven": self.confirm_driven,
            "detail": self.detail,
            "steps": list(self.steps),
            # "real" only when a genuine MWA handshake completed (anti-deception)
            "backend_status": "real" if self.handshake else "unavailable",
            "execution_proof": {
                "tool": "mwa_probe_client",
                "handshake": self.handshake,
                "confirm_driven": self.confirm_driven,
                # mirror the wallet's signed response so the Dynamic Proof
                # Gate sees the actual signature evidence in the proof
                "signed_response": (self.signed_response or "")[:200],
            },
        }


class MWAProbeClient:
    """Automated MWA sign test: deeplink → handshake → sign → auto-confirm."""

    def __init__(
        self,
        serial: str,
        port: int = 49999,
        session: Optional[MWASession] = None,
        runner: Optional[Runner] = None,
        adb: str = "adb",
    ):
        self.serial = serial
        self.port = port
        self.session = session or MWASession()
        self.runner = runner or _default_runner
        self.adb = adb

    def trigger_association(self) -> bool:
        """V7: deeplink the wallet to this session's local association URI."""
        return deeplink_navigate(
            self.serial, self.session.association_uri(self.port), self.runner, self.adb
        )

    def run_sign_test(
        self,
        transport: MWATransport,
        addresses_b64: List[str],
        payloads_b64: List[str],
        confirm_fn: Optional[Callable[[], bool]] = None,
        recv_timeout: float = 10.0,
    ) -> MWAProbeResult:
        """Full automated flow over ``transport`` (injectable). ``confirm_fn`` (e.g. an
        LLMUIDriver auto-confirm) is invoked after the sign request is sent."""
        r = MWAProbeResult()
        try:
            # 1. HELLO handshake
            transport.send(self.session.send_hello())
            r.steps.append("hello_sent")
            hello_rsp = transport.recv(recv_timeout)
            if len(hello_rsp) < 65:
                r.detail = f"HELLO_RSP too short ({len(hello_rsp)})"
                return r
            self.session.derive_session_key(hello_rsp[:65])
            r.handshake = self.session.is_established  # property, not a method
            r.steps.append("session_established")

            # 2. sign_messages request (encrypted frame)
            params = MWASession.sign_messages_params(addresses_b64, payloads_b64)
            req = {"jsonrpc": "2.0", "id": 1, "method": "sign_messages", "params": params}
            transport.send(self.session.encrypt(json.dumps(req).encode()))
            r.steps.append("sign_request_sent")

            # 3. auto-confirm the on-device dialog (P4-1 LLMUIDriver)
            if confirm_fn is not None:
                r.confirm_driven = bool(confirm_fn())
                r.steps.append(f"confirm_driven={r.confirm_driven}")

            # 4. receive + decrypt the signed response
            resp_frame = transport.recv(recv_timeout)
            plaintext = self.session.decrypt(resp_frame)
            r.signed_response = plaintext.decode("utf-8", errors="replace")
            r.ok = True
            r.steps.append("signed_response_received")
        except Exception as e:  # honest failure — no fabricated signature
            logger.error(f"MWA sign test failed: {e}")
            r.detail = str(e)
        finally:
            try:
                transport.close()
            except Exception:
                pass
        return r


# --- Optional websocket dependency ---
try:
    import websocket as _websocket_module  # websocket-client

    _HAS_WEBSOCKET = True
except ImportError:  # pragma: no cover
    _websocket_module = None  # type: ignore[assignment]
    _HAS_WEBSOCKET = False


class WsTransport(MWATransport):
    """WebSocket-based MWA transport backed by websocket-client."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 49327,
        subprotocol: str = "com.solana.mobilewalletadapter.v1",
        timeout: float = 2.0,
    ) -> None:
        if not _HAS_WEBSOCKET:
            raise ImportError("websocket-client is required for WsTransport")
        self._host = host
        self._port = port
        self._subprotocol = subprotocol
        self._timeout = timeout
        self._ws: _websocket_module.WebSocket | None = None

    def connect(self, max_retries: int = 40, interval: float = 2.0) -> bool:
        """Connect to MWA wallet WS endpoint with retry (server starts on user action)."""
        import time

        url = f"ws://{self._host}:{self._port}/solana-wallet"
        for attempt in range(max_retries):
            try:
                ws = _websocket_module.WebSocket()
                ws.connect(url, subprotocols=[self._subprotocol], timeout=self._timeout)
                self._ws = ws
                return True
            except Exception:  # noqa: BLE001
                if attempt < max_retries - 1:
                    time.sleep(interval)
        return False

    def send(self, data: bytes) -> None:
        if self._ws is None:
            raise RuntimeError("WsTransport: not connected")
        self._ws.send_binary(data)

    def recv(self, timeout: float = 10.0) -> bytes:
        if self._ws is None:
            raise RuntimeError("WsTransport: not connected")
        self._ws.settimeout(timeout)
        raw = self._ws.recv()
        return raw if isinstance(raw, bytes) else raw.encode()

    def close(self) -> None:
        if self._ws is not None:
            try:
                self._ws.close()
            except Exception:  # noqa: BLE001
                pass
            self._ws = None


def make_ws_transport(
    serial: str,
    port: int = 49327,
    adb: str = "adb",
    runner: Optional[Any] = None,
) -> WsTransport:
    """Set up adb port-forward then return a connected WsTransport."""
    import subprocess

    fwd_cmd = [adb, "-s", serial, "forward", f"tcp:{port}", f"tcp:{port}"]
    if runner is not None:
        runner(fwd_cmd)
    else:
        subprocess.run(fwd_cmd, check=True, capture_output=True)

    transport = WsTransport(port=port)
    if not transport.connect():
        raise RuntimeError(
            f"WsTransport: failed to connect to MWA server on {serial}:{port} after retries"
        )
    return transport
