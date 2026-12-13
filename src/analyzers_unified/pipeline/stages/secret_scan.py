"""SecretScanStage (P2-1) — hardcoded-secret detection for the analysis pipeline.

Three-layer design (trufflehog-inspired double layer + Shannon entropy):

1. Regex detectors (29) for known credential formats: Bearer tokens, JWTs, AWS /
   GCP / Stripe (secret vs publishable) / GitHub / Slack / SendGrid / Twilio / Telegram
   / Discord keys, PEM private keys, Solana-RPC provider keys, and generic ``key="secret"``
   assignments. FP-prone hex/base64 shapes (twilio SK, mailgun, square) require their
   provider keyword nearby; generic matches drop dotted-constant identifiers.
2. Shannon-entropy layer for unknown-format high-entropy strings — but ONLY when the
   token sits in a secret-indicating context (a ``key``/``token``/``secret``/``auth``
   keyword nearby). This is the trufflehog lesson: a bare high-entropy base58 string
   (e.g. a Solana public key) is NOT a secret, so context-gating avoids that whole FP
   class at the source rather than relying on downstream suppression.
3. Severity grading by context: a Bearer to a first-party API (``*.jup.ag``) is
   CRITICAL (app-wide shared credential); third-party Bearer / generic key = HIGH;
   public client identifiers (Privy ``client-...``) = INFO.

Findings are emitted as ``HARDCODED_SECRET`` dicts and run through the existing
``FPSuppressionEngine`` so benign matches (Privy client id, public keys, placeholder
addresses) are suppressed — Jupiter cross-validated. Optional live-token verification
is gated behind ``enable_live_token_check`` (off by default; responsible disclosure)
and is NOT performed here, so every finding is honestly ``backend_status="static"``.

Cross-validated against real Jupiter Mobile: the three hardcoded Bearer tokens in
``gc1.java:472/480/484`` are all detected and graded HIGH. NOTE (honest): jadx splits
the token from its target URL (the host is configured in a separate Retrofit builder,
not co-located in gc1.java), so static proximity alone cannot raise them to CRITICAL —
the report's CRITICAL rating for the mobile-api.jup.ag token came from the analyst's
cross-file URL→token mapping. The CRITICAL grade here fires only when a first-party
host IS co-located with the token (e.g. a full-URL secret or same-block config).
"""

from __future__ import annotations

import hashlib
import math
import os
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from ..context import PipelineContext, VulnerabilityInfo
from .base import BasePipelineStage


if TYPE_CHECKING:
    from src.analyzers_unified.formats.apk.fp_suppression import FPSuppressionEngine


# ── secret detectors (name, regex, base severity, capture group, required_context) ──
# required_context: if set, the match is only kept when that keyword appears in a ±64
# char window — used for FP-prone hex/base64 shapes (twilio SK, mailgun key-, square
# EAAA) that otherwise match plain hashes in decompiled code.
def _c(p: str) -> re.Pattern[str]:
    return re.compile(p)


_DETECTORS: Tuple[Tuple[str, re.Pattern[str], str, int, Optional[str]], ...] = (
    ("bearer_token", _c(r"[Bb]earer\s+([A-Za-z0-9._~+/=-]{16,})"), "HIGH", 1, None),
    (
        "jwt",
        _c(r"(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"),
        "HIGH",
        1,
        None,
    ),
    ("aws_access_key", _c(r"(AKIA[0-9A-Z]{16})"), "HIGH", 1, None),
    ("aws_secret_key", _c(r"(?i)aws.{0,24}['\"]([A-Za-z0-9/+=]{40})['\"]"), "HIGH", 1, None),
    ("google_api_key", _c(r"(AIza[0-9A-Za-z_-]{35})"), "HIGH", 1, None),
    ("firebase_cloud_messaging", _c(r"(AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140})"), "HIGH", 1, None),
    # Stripe: sk/rk_live = SECRET (critical); pk_live = PUBLISHABLE (public, info-only).
    ("stripe_secret_key", _c(r"((?:sk|rk)_live_[0-9a-zA-Z]{20,})"), "CRITICAL", 1, None),
    ("stripe_publishable_key", _c(r"(pk_live_[0-9a-zA-Z]{20,})"), "INFO", 1, None),
    ("stripe_test_key", _c(r"((?:pk|sk|rk)_test_[0-9a-zA-Z]{20,})"), "MEDIUM", 1, None),
    ("github_pat", _c(r"(gh[pousr]_[0-9A-Za-z]{36,})"), "HIGH", 1, None),
    ("github_fine_grained_pat", _c(r"(github_pat_[0-9A-Za-z_]{60,})"), "HIGH", 1, None),
    ("gitlab_pat", _c(r"(glpat-[0-9A-Za-z_-]{20,})"), "HIGH", 1, None),
    ("slack_token", _c(r"(xox[baprs]-[0-9A-Za-z-]{10,})"), "HIGH", 1, None),
    (
        "slack_webhook",
        _c(r"(https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,})"),
        "MEDIUM",
        1,
        None,
    ),
    ("npm_token", _c(r"(npm_[0-9A-Za-z]{36})"), "HIGH", 1, None),
    ("pypi_token", _c(r"(pypi-AgEIcHlwaS[A-Za-z0-9_-]{40,})"), "HIGH", 1, None),
    # OpenAI: modern sk-proj-*, legacy sk-<48>, and the T3BlbkFJ-marker form.
    (
        "openai_key",
        _c(
            r"(sk-proj-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{48}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,})"
        ),
        "HIGH",
        1,
        None,
    ),
    ("sendgrid_key", _c(r"(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})"), "HIGH", 1, None),
    ("mailgun_key", _c(r"(key-[0-9a-zA-Z]{32})"), "HIGH", 1, "mailgun"),
    ("twilio_api_key", _c(r"(SK[0-9a-fA-F]{32})"), "HIGH", 1, "twilio"),
    ("mapbox_secret_token", _c(r"(sk\.eyJ[A-Za-z0-9_-]{50,})"), "HIGH", 1, None),
    ("telegram_bot_token", _c(r"([0-9]{8,10}:AA[A-Za-z0-9_-]{32,})"), "HIGH", 1, None),
    # Discord: first segment is variable length for post-2022 tokens (user-id base64).
    (
        "discord_bot_token",
        _c(r"([MNO][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,})"),
        "HIGH",
        1,
        None,
    ),
    (
        "discord_webhook",
        _c(r"(https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]{30,})"),
        "MEDIUM",
        1,
        None,
    ),
    (
        "square_access_token",
        _c(r"(sq0atp-[0-9A-Za-z_-]{22}|EAAA[A-Za-z0-9]{60})"),
        "HIGH",
        1,
        "square",
    ),
    (
        "private_key_pem",
        _c(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----)"),
        "CRITICAL",
        1,
        None,
    ),
    (
        "solana_rpc_provider_key",
        _c(
            r"(?i)(?:helius|rpcpool|quicknode|alchemy|ankr)[^\s\"']*[?&/](?:api[-_]?key=|v2/)?([A-Za-z0-9_-]{20,})"
        ),
        "HIGH",
        1,
        None,
    ),
    ("privy_client_id", _c(r"(client-[A-Za-z0-9]{40,})"), "INFO", 1, None),
    (
        "generic_credential_assignment",
        _c(
            r"(?i)(?:api[_-]?key|secret|token|password|passwd|pwd|auth[_-]?token|"
            r"access[_-]?token|client[_-]?secret|private[_-]?key|credential)"
            r"[\"']?\s*[:=]\s*[\"']([^\"'\s]{12,})[\"']"
        ),
        "MEDIUM",
        1,
        None,
    ),
)

# Entropy-layer gating: a high-entropy token is a secret candidate only near one of
# these keywords. Substring (not word-boundary) match so camelCase variable names
# like ``mySecret`` / ``authToken`` / ``apiKey`` still trigger. Compound forms
# (api_key/access_key/private_key) avoid the bare "key" FP class (monkey/keyboard).
# NOTE: bare "auth" is deliberately excluded — it substring-matches authority/author/
# oauth and made Solana program-authority pubkeys (mintAuthority=...) false-positive.
# The specific forms below keep authToken/authorization/oauth context without that FP.
_SECRET_CONTEXT_KEYWORDS = (
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "password",
    "passwd",
    "credential",
    "bearer",
    "privatekey",
    "private_key",
    "accesskey",
    "access_key",
    "clientsecret",
    "client_secret",
    "authtoken",
    "authorization",
    "oauth",
)


def _has_secret_context(before: str) -> bool:
    low = before.lower()
    return any(kw in low for kw in _SECRET_CONTEXT_KEYWORDS)


# Entropy-layer FP guards: identifiers/constants and on-chain addresses are not secrets.
_IDENTIFIER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$")  # a.b.CONST
_SCREAMING_RE = re.compile(r"^[A-Z][A-Z0-9_]{8,}$")  # SCREAMING_SNAKE_CONSTANT
# base58 (no 0/O/I/l) 32–48 chars = a Solana/EVM-ish on-chain ADDRESS or token-list
# entry (public, not secret). 64-byte secret keys encode to ~88 chars (outside range).
_BASE58_ADDR_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,48}$")
# Sequential alphabet/charset constants (base58/base64 tables) are not secrets.
_CHARSET_MARKERS = ("ABCDEFGHIJ", "abcdefghij", "0123456789", "ABCDEFGHIJKLMNOP")


def _looks_identifier(value: str) -> bool:
    return bool(_IDENTIFIER_RE.match(value) or _SCREAMING_RE.match(value))


def _looks_charset(value: str) -> bool:
    return any(marker in value for marker in _CHARSET_MARKERS)


# Candidate tokens for the entropy layer (long-ish, secret-shaped).
_ENTROPY_CANDIDATE = re.compile(r"[A-Za-z0-9._~+/=-]{20,}")
_ENTROPY_THRESHOLD = 4.5  # bits/char (Shannon)
_ENTROPY_MIN_LEN = 20
_CONTEXT_WINDOW = 48  # chars before a candidate to search for a secret keyword

# First-party API hosts → a leaked credential here is app-wide CRITICAL.
_FIRST_PARTY_HOSTS = ("jup.ag",)

# Source-scan limits (defensive; the live pipeline corpus is dex/resource strings).
# NOTE: a full jadx decompile of a real wallet APK is 30k+ files; a 6000 cap silently
# truncated the walk BEFORE reaching the file with hardcoded tokens (Jupiter V1 gc1.java
# at sources/defpackage/), missing a real CRITICAL finding. The cap is a runaway
# backstop, not a coverage limit — set it above a typical large decompile and keep the
# truncation warning so any further truncation is loud, never silent. (P4-4)
_MAX_FILE_BYTES = 5 * 1024 * 1024
_MAX_TOTAL_FILES = 50000
_TEXT_EXTS = (
    ".java",
    ".kt",
    ".smali",
    ".js",
    ".json",
    ".xml",
    ".properties",
    ".txt",
    ".yaml",
    ".yml",
    ".cfg",
    ".conf",
    ".gradle",
    ".html",
)
# Printable-ASCII run extraction from binary files (dex/so/arsc) — classic `strings`.
_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{8,}")
_SCAN_EXTS = (".dex", ".so", ".arsc", ".bin")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


@dataclass
class SecretFinding:
    secret_type: str
    value: str
    severity: str
    source: str = ""
    entropy: float = 0.0
    line: int = 0  # 1-indexed match line within the scanned blob (0 = unknown)

    @staticmethod
    def redact(value: str) -> str:
        if len(value) <= 8:
            return "*" * len(value)
        return f"{value[:4]}…{value[-4:]} (len={len(value)})"

    def _location(self) -> str:
        """source:line reference (rank-12). 富化真实行号使 FQS _has_code_location
        (需 file.ext:line 模式)正确评分 —— 修复前无行号 → 降 8 分。行号从 match
        位置真实计算(非伪造); source 为空或 line 未知时退回纯 source 不产生悬空冒号。"""
        if self.source and self.line > 0:
            return f"{self.source}:{self.line}"
        return self.source

    @staticmethod
    def secret_hash(value: str) -> str:
        """C-S9 (cycle 22, 对标 semgrep --compute-secret-hash): 值级指纹。

        与 location-dependent 的 finding id 不同, secret_hash 只由 secret 值
        决定 — 同一 secret 出现在多个位置/文件时, 下游可按 secret_hash 聚合
        成"同一凭证泄露 N 处"视图, 而非 N 条独立 finding。
        sha256[:16] 与 compute_fingerprint (FP-<sha256[:16]>) 同格式。"""
        return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        loc = self._location()
        return {
            "finding_type": "HARDCODED_SECRET",
            "secret_type": self.secret_type,
            "severity": self.severity,
            # full value retained for FP value-pattern matching + dedup; reports redact.
            "value": self.value,
            "redacted": self.redact(self.value),
            "secret_hash": self.secret_hash(self.value),
            "evidence": f"{self.secret_type} in {loc}: {self.redact(self.value)}",
            "location": loc,
            "line": self.line,
            "entropy": round(self.entropy, 2),
            "backend_status": "static",  # no live verification performed
        }


class SecretScanner:
    """Pure (no I/O) secret detector: regex + context-gated entropy + grading."""

    def scan_text(
        self, text: str, source: str = "", literal_mode: bool = False
    ) -> List[SecretFinding]:
        """Scan a blob. literal_mode=True means ``text`` is itself a single string
        literal (e.g. a dex-pool / resource string), so the entropy layer's
        quote-prefix requirement (meant for source code) is relaxed."""
        findings: List[SecretFinding] = []
        seen: set[Tuple[str, str]] = set()

        # Layer 1: regex detectors
        for name, pattern, base_sev, group, req_ctx in _DETECTORS:
            for m in pattern.finditer(text):
                value = m.group(group)
                if not value or self._looks_placeholder(value):
                    continue
                # generic detectors must not fire on dotted constants / class identifiers
                # captured as the value (e.g. firebase.NEW_TOKEN, credentials.TYPE_X).
                if name.startswith("generic_") and _looks_identifier(value):
                    continue
                window = text[max(0, m.start() - 64) : m.end() + 64]
                if req_ctx is not None and req_ctx not in window.lower():
                    continue  # FP-prone shape requires its provider keyword nearby
                key = (name, value)
                if key in seen:
                    continue
                seen.add(key)
                # grade on the SAME LINE only — proximity across lines (e.g. a host in a
                # preceding comment) must not upgrade an unrelated token to CRITICAL.
                ls = text.rfind("\n", 0, m.start()) + 1
                le = text.find("\n", m.end())
                line = text[ls : le if le != -1 else len(text)]
                line_no = text.count("\n", 0, m.start()) + 1  # 真实 1-indexed 行号
                findings.append(
                    SecretFinding(
                        secret_type=name,
                        value=value,
                        severity=self._grade(name, base_sev, line),
                        source=source,
                        entropy=_shannon_entropy(value),
                        line=line_no,
                    )
                )

        # Layer 2: context-gated entropy for unknown-format secrets
        for m in _ENTROPY_CANDIDATE.finditer(text):
            value = m.group(0)
            if len(value) < _ENTROPY_MIN_LEN:
                continue
            if any(value == v for _, v in seen):  # already caught by a regex
                continue
            # only string-LITERAL values qualify (source mode): the char before must be a
            # quote. Drops decompiled-code noise (method names, class paths, URLs) that is
            # never a quoted secret literal. Skipped in literal_mode (dex/resource strings
            # are themselves the whole value, with no surrounding quotes).
            if not literal_mode and (m.start() == 0 or text[m.start() - 1] not in ('"', "'")):
                continue
            ent = _shannon_entropy(value)
            if ent < _ENTROPY_THRESHOLD:
                continue
            if _looks_identifier(value) or _BASE58_ADDR_RE.match(value):
                continue  # package/constant identifier or on-chain address → not a secret
            if "/" in value or "\\" in value or _looks_charset(value):
                continue  # URL/path fragment or an alphabet/charset constant, not a secret
            before = text[max(0, m.start() - _CONTEXT_WINDOW) : m.start()]
            if not _has_secret_context(before):
                continue  # high-entropy but no secret context → likely pubkey/hash, skip
            if self._looks_placeholder(value):
                continue
            key = ("high_entropy", value)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                SecretFinding(
                    secret_type="high_entropy_secret",
                    value=value,
                    severity="MEDIUM",
                    source=source,
                    entropy=ent,
                    line=text.count("\n", 0, m.start()) + 1,  # 真实 1-indexed 行号
                )
            )
        return findings

    def scan_strings(self, strings: List[str], source: str = "strings") -> List[SecretFinding]:
        out: List[SecretFinding] = []
        seen_vals: set[str] = set()
        for s in strings:
            for f in self.scan_text(s, source, literal_mode=True):
                if f.value in seen_vals:
                    continue
                seen_vals.add(f.value)
                out.append(f)
        return out

    @staticmethod
    def _looks_placeholder(value: str) -> bool:
        low = value.lower()
        if any(
            tok in low
            for tok in (
                "example",
                "placeholder",
                "your_",
                "yourkey",
                "xxxx",
                "0000000000",
                "dummy",
                "changeme",
                "<",
                ">",
                "test_key",
                "sample",
                "redacted",
                "insert_",
                "_here",
                "_value",
                "todo",
                "fixme",
                "replace_",
                "enter_",
            )
        ):
            return True
        # all-same or trivially repeating
        return len(set(value)) <= 3

    @staticmethod
    def _grade(secret_type: str, base_sev: str, line: str) -> str:
        if secret_type in ("bearer_token", "jwt", "generic_credential_assignment"):
            # CRITICAL only when a first-party host is on the SAME line as the token
            # (e.g. a full-URL secret / same-statement config) — avoids fuzzy proximity.
            if any(host in line for host in _FIRST_PARTY_HOSTS):
                return "CRITICAL"
        return base_sev


class SecretScanStage(BasePipelineStage):
    name = "secret_scan"
    description = "Hardcoded secret detection (regex + entropy) with FP suppression"

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._scanner = SecretScanner()
        self._fp_engine: Optional[FPSuppressionEngine] = None
        self._fqs: Any = None  # H1 pipeline: FindingQualityScorer (lazy)

    def _get_fp_engine(self) -> Optional[FPSuppressionEngine]:
        if self._fp_engine is None:
            try:
                from src.analyzers_unified.formats.apk.fp_suppression import FPSuppressionEngine

                self._fp_engine = FPSuppressionEngine()
            except Exception as e:  # FP engine optional — degrade to no suppression
                self.logger.warning(f"FP engine unavailable, no secret suppression: {e}")
                self._fp_engine = None
        return self._fp_engine

    def _get_fqs(self) -> Any:
        """H1 pipeline: FindingQualityScorer lazy init (仿 fp_engine, 打分可选降级)。"""
        if self._fqs is None:
            try:
                from src.analyzers_unified.formats.apk.finding_quality_scorer import (
                    FindingQualityScorer,
                )

                self._fqs = FindingQualityScorer()
            except Exception as e:  # FQS optional — degrade to no scoring
                self.logger.warning(f"FQS unavailable, no quality scoring: {e}")
                self._fqs = None
        return self._fqs

    async def _apply_cross_validation(self, kept: list) -> dict:
        """H1 pipeline: 高质量 finding 3-LLM 交叉验证 (gated 启用时)。失败降级不中断扫描。"""
        try:
            from src.analyzers_unified.formats.apk.h1_cross_validator import (
                H1CrossValidator,
                apply_cross_validation,
            )

            validator = H1CrossValidator()  # 真实 3-LLM (gated 已启用, gateway 生产可用)
            return await apply_cross_validation(kept, validator)
        except Exception as e:  # LLM/gateway 失败 — 降级不阻塞扫描
            self.logger.warning(f"H1 cross-validation failed: {e}")
            return {"validated": 0, "fast_track": 0, "rejected": 0}

    async def execute(self, context: PipelineContext) -> PipelineContext:
        findings: List[SecretFinding] = []
        seen: set[str] = set()

        # corpus 1: strings already extracted by static analysis (if Layer ran first)
        for f in self._scanner.scan_strings(context.strings or [], "static_strings"):
            if f.value not in seen:
                seen.add(f.value)
                findings.append(f)

        # corpus 2: self-contained scan of unpacked files (Layer-1 parallel safe)
        for f in self._scan_unpacked(context):
            if f.value not in seen:
                seen.add(f.value)
                findings.append(f)

        raw_dicts = [f.to_dict() for f in findings]
        kept, suppressed_pairs = self._apply_fp(raw_dicts)
        # H1 pipeline: fp 过滤后, FQS 给保留 finding 打质量分 + submit_decision (in-place)
        fqs_stats = {"scored": 0, "submit_worthy": 0}
        scorer = self._get_fqs()
        if scorer is not None:
            from src.analyzers_unified.formats.apk.finding_quality_scorer import (
                apply_quality_scores,
            )

            fqs_stats = apply_quality_scores(kept, scorer)
        # H1 pipeline: 对 FQS 高分 finding 做 3-LLM 交叉验证 (gated 默认 off — 昂贵, 每 finding 3 LLM)
        cv_stats = {"validated": 0, "fast_track": 0, "rejected": 0}
        if os.getenv("SENTINEL_H1_CROSS_VALIDATION", "").lower() in ("1", "true", "yes"):
            cv_stats = await self._apply_cross_validation(kept)
        for d in kept:
            context.add_vulnerability(self._to_vuln(d))
        # P4-3: retain FP-suppressed findings (with rule reason) for the report's
        # 'suppressed' triage column — transparency over silent dropping.
        for d, reason in suppressed_pairs:
            context.add_suppressed(self._to_vuln(d, suppression_reason=reason))

        context.runtime_data["secret_scan"] = {
            "total_detected": len(raw_dicts),
            "kept": len(kept),
            "suppressed": len(suppressed_pairs),
            "backend_status": "static",
            "fqs_scored": fqs_stats["scored"],  # H1: FQS 打分数量
            "fqs_submit_worthy": fqs_stats["submit_worthy"],  # submit_decision=SUBMIT_* 数量
            "cv_validated": cv_stats["validated"],  # H1: 3-LLM 交叉验证数量 (gated)
            "cv_fast_track": cv_stats["fast_track"],  # 3/3 共识通过
        }
        self.logger.info(
            f"Secret scan: {len(raw_dicts)} detected, {len(kept)} kept, "
            f"{len(suppressed_pairs)} suppressed (FP)"
        )
        return context

    def _scan_unpacked(self, context: PipelineContext) -> List[SecretFinding]:
        root = context.unpacked_dir
        out: List[SecretFinding] = []
        if not root or not os.path.isdir(root):
            return out
        count = 0
        for dirpath, _dirs, fnames in os.walk(root):
            for fname in fnames:
                if count >= _MAX_TOTAL_FILES:
                    self.logger.warning(
                        "secret_scan: file cap %d reached; truncated", _MAX_TOTAL_FILES
                    )
                    return out
                fpath = os.path.join(dirpath, fname)
                low = fname.lower()
                try:
                    if low.endswith(_TEXT_EXTS):
                        if os.path.getsize(fpath) > _MAX_FILE_BYTES:
                            continue
                        with open(fpath, encoding="utf-8", errors="ignore") as fh:
                            text = fh.read()
                        out.extend(self._scanner.scan_text(text, fpath))
                        count += 1
                    elif low.endswith(_SCAN_EXTS):
                        if os.path.getsize(fpath) > _MAX_FILE_BYTES:
                            continue
                        with open(fpath, "rb") as fh:
                            blob = fh.read()
                        runs = [r.decode("ascii", "ignore") for r in _PRINTABLE_RUN.findall(blob)]
                        out.extend(self._scanner.scan_strings(runs, fpath))
                        count += 1
                except OSError:
                    continue
        return out

    def _apply_fp(
        self, dicts: List[Dict[str, Any]]
    ) -> Tuple[List[Dict[str, Any]], List[Tuple[Dict[str, Any], str]]]:
        """Returns (kept, suppressed_pairs). Only explicit `suppress` verdicts drop a
        finding; `passed` (incl. severity-capped) AND `needs_verification` are kept —
        the latter are real-but-unproven and must not be silently lost.
        suppressed_pairs = [(finding_dict, reason)] so the report's 'suppressed' column
        can show WHY each was filtered (P4-3 transparency)."""
        engine = self._get_fp_engine()
        if engine is None or not getattr(engine, "is_loaded", False):
            return dicts, []
        result = engine.filter_findings(dicts)
        kept = list(result.passed) + [f for f, _ in result.needs_verification]
        suppressed_pairs = [
            # rstrip (not strip) so a rule_id starting with ':' isn't mangled; fall back
            # to the rule_id alone so the reason is never empty (audit transparency).
            (
                f,
                f"{v.rule_id}: {v.justification}".rstrip(": ")
                or f"FP rule {v.rule_id or '(unknown)'}",
            )
            for f, v in result.suppressed
        ]
        return kept, suppressed_pairs

    @staticmethod
    def _to_vuln(d: Dict[str, Any], suppression_reason: str = "") -> VulnerabilityInfo:
        digest = hashlib.sha1(str(d.get("value", "")).encode(), usedforsecurity=False).hexdigest()[
            :8
        ]  # secret 去重 ID (避免存原始 secret), 非安全用途
        return VulnerabilityInfo(
            vuln_id=f"SECRET-{d.get('secret_type', 'unknown')}-{digest}",
            title=f"Hardcoded secret ({d.get('secret_type', 'unknown')})",
            severity=str(d.get("severity", "MEDIUM")).upper(),
            description=f"Hardcoded {d.get('secret_type')} credential detected in {d.get('location', '')}.",
            location=str(d.get("location", "")),
            evidence=str(d.get("evidence", "")),
            stage_source="secret_scan",
            confidence=0.7,
            cwe_id="CWE-798",  # Use of Hard-coded Credentials
            verified=False,
            backend_status=str(d.get("backend_status", "real")),  # P2-3 tri-state
            suppression_reason=suppression_reason,  # P4-3 (empty for kept findings)
        )

    def _get_result_summary(self, context: PipelineContext) -> str:
        s = context.runtime_data.get("secret_scan", {})
        return f"Secrets: {s.get('kept', 0)} kept / {s.get('total_detected', 0)} detected"
