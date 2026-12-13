"""
APK Parse Cache + Tool Pre-filter
==================================

Two classes:
  - APKParseCache  — lazy, thread-safe manifest parsing; immutable cached results
  - ToolPrefilter  — rule-based tool skip-set generator (8 independent rules)

Usage::

    from .apk_prefilter import APKParseCache, ToolPrefilter

    cache = APKParseCache("/path/to/app.apk")
    prefilter = ToolPrefilter()
    skip = prefilter.get_skip_set(cache, all_tool_names)
    tools_to_run = [t for t in all_tool_names if t not in skip]
"""

from __future__ import annotations

import logging
import os
import threading
import zipfile
from pathlib import Path
from typing import Any, FrozenSet, Optional, Set, Tuple


logger = logging.getLogger(__name__)

# Sentinel object that distinguishes "not yet parsed" from "parsed but empty".
_UNSET = object()


# ---------------------------------------------------------------------------
# APKParseCache
# ---------------------------------------------------------------------------


class APKParseCache:
    """Lazy, thread-safe wrapper around androguard's APK parser.

    Each property is computed exactly once on first access and stored as an
    immutable type (frozenset / tuple / primitive). If parsing fails for any
    reason the property returns a safe empty default so callers never need to
    handle exceptions.

    Parameters
    ----------
    apk_path:
        Absolute or relative path to the APK file.
    """

    def __init__(self, apk_path: str) -> None:
        self._apk_path: str = str(apk_path)
        self._lock = threading.RLock()  # RLock: reentrant — _detect_webview calls sub-properties

        # Internal cache slots — _UNSET means not yet evaluated.
        self._androguard_apk: object = _UNSET  # the parsed APK object or None
        self._permissions: object = _UNSET
        self._activities: object = _UNSET
        self._services: object = _UNSET
        self._receivers: object = _UNSET
        self._providers: object = _UNSET
        self._package_name: object = _UNSET
        self._min_sdk: object = _UNSET
        self._target_sdk: object = _UNSET
        self._has_native_libs: object = _UNSET
        self._uses_webview: object = _UNSET
        # C2-W5: framework detection slots
        self._is_flutter: object = _UNSET
        self._is_unity: object = _UNSET
        self._uses_firebase: object = _UNSET

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _get_apk_obj(self) -> Any:
        """Return the cached androguard APK object (or None on failure).

        Androguard logs verbose messages via loguru; we silence them around
        the import and parse so they don't pollute structured logging.
        """
        if self._androguard_apk is not _UNSET:
            return self._androguard_apk

        with self._lock:
            # Double-checked locking
            if self._androguard_apk is not _UNSET:
                return self._androguard_apk

            apk_obj = None
            try:
                # Suppress androguard's loguru output during import and parse
                try:
                    from loguru import logger as _loguru_logger

                    _loguru_logger.disable("androguard")
                except Exception:
                    pass

                try:
                    from androguard.core.apk import APK
                except ImportError:
                    try:
                        from androguard.core.bytecodes.apk import APK  # type: ignore[no-redef]
                    except ImportError:
                        APK = None  # type: ignore[assignment,misc]

                if APK is not None:
                    apk_obj = APK(self._apk_path)
            except Exception as exc:
                logger.debug("APKParseCache: failed to parse %s — %s", self._apk_path, exc)
                apk_obj = None

            self._androguard_apk = apk_obj
            return apk_obj

    # ------------------------------------------------------------------
    # Public cached properties
    # ------------------------------------------------------------------

    @property
    def permissions(self) -> FrozenSet[str]:
        """All declared + requested permissions as a frozenset of strings."""
        if self._permissions is _UNSET:
            with self._lock:
                if self._permissions is _UNSET:
                    apk = self._get_apk_obj()
                    try:
                        raw = apk.get_permissions() if apk else []
                        self._permissions = frozenset(raw or [])
                    except Exception:
                        self._permissions = frozenset()
        return self._permissions  # type: ignore[return-value]

    @property
    def activities(self) -> Tuple[str, ...]:
        """All activity class names declared in the manifest."""
        if self._activities is _UNSET:
            with self._lock:
                if self._activities is _UNSET:
                    apk = self._get_apk_obj()
                    try:
                        raw = apk.get_activities() if apk else []
                        self._activities = tuple(raw or [])
                    except Exception:
                        self._activities = ()
        return self._activities  # type: ignore[return-value]

    @property
    def services(self) -> Tuple[str, ...]:
        """All service class names declared in the manifest."""
        if self._services is _UNSET:
            with self._lock:
                if self._services is _UNSET:
                    apk = self._get_apk_obj()
                    try:
                        raw = apk.get_services() if apk else []
                        self._services = tuple(raw or [])
                    except Exception:
                        self._services = ()
        return self._services  # type: ignore[return-value]

    @property
    def receivers(self) -> Tuple[str, ...]:
        """All broadcast receiver class names declared in the manifest."""
        if self._receivers is _UNSET:
            with self._lock:
                if self._receivers is _UNSET:
                    apk = self._get_apk_obj()
                    try:
                        raw = apk.get_receivers() if apk else []
                        self._receivers = tuple(raw or [])
                    except Exception:
                        self._receivers = ()
        return self._receivers  # type: ignore[return-value]

    @property
    def providers(self) -> Tuple[str, ...]:
        """All content provider class names declared in the manifest."""
        if self._providers is _UNSET:
            with self._lock:
                if self._providers is _UNSET:
                    apk = self._get_apk_obj()
                    try:
                        raw = apk.get_providers() if apk else []
                        self._providers = tuple(raw or [])
                    except Exception:
                        self._providers = ()
        return self._providers  # type: ignore[return-value]

    @property
    def package_name(self) -> str:
        """Application package name (empty string on failure)."""
        if self._package_name is _UNSET:
            with self._lock:
                if self._package_name is _UNSET:
                    apk = self._get_apk_obj()
                    try:
                        self._package_name = (apk.get_package() or "") if apk else ""
                    except Exception:
                        self._package_name = ""
        return self._package_name  # type: ignore[return-value]

    @property
    def min_sdk(self) -> int:
        """Minimum SDK version (0 on failure)."""
        if self._min_sdk is _UNSET:
            with self._lock:
                if self._min_sdk is _UNSET:
                    apk = self._get_apk_obj()
                    try:
                        raw = apk.get_min_sdk_version() if apk else None
                        self._min_sdk = int(raw) if raw is not None else 0
                    except Exception:
                        self._min_sdk = 0
        return self._min_sdk  # type: ignore[return-value]

    @property
    def target_sdk(self) -> int:
        """Target SDK version (0 on failure)."""
        if self._target_sdk is _UNSET:
            with self._lock:
                if self._target_sdk is _UNSET:
                    apk = self._get_apk_obj()
                    try:
                        raw = apk.get_target_sdk_version() if apk else None
                        self._target_sdk = int(raw) if raw is not None else 0
                    except Exception:
                        self._target_sdk = 0
        return self._target_sdk  # type: ignore[return-value]

    @property
    def has_native_libs(self) -> bool:
        """True if the APK contains at least one .so file under lib/."""
        if self._has_native_libs is _UNSET:
            with self._lock:
                if self._has_native_libs is _UNSET:
                    result = False
                    try:
                        with zipfile.ZipFile(self._apk_path, "r") as zf:
                            for name in zf.namelist():
                                if name.startswith("lib/") and name.endswith(".so"):
                                    result = True
                                    break
                    except Exception as exc:
                        logger.debug(
                            "APKParseCache.has_native_libs: zip error for %s — %s",
                            self._apk_path,
                            exc,
                        )
                        result = False
                    self._has_native_libs = result
        return self._has_native_libs  # type: ignore[return-value]

    @property
    def uses_webview(self) -> bool:
        """True if the manifest or activities suggest WebView usage.

        Detection heuristics (any one is sufficient):
        - Activity/service class name contains "webview" (case-insensitive)
        - A declared permission contains "INTERNET" + any of:
          "WEBVIEW", "JS_INTERFACE", "DEEPLINK"  (unlikely but guards future)
        - Component names include WebView-related patterns
        """
        if self._uses_webview is _UNSET:
            with self._lock:
                if self._uses_webview is _UNSET:
                    self._uses_webview = self._detect_webview()
        return self._uses_webview  # type: ignore[return-value]

    def _detect_webview(self) -> bool:
        """Internal: check manifest components for WebView indicators."""
        _WEBVIEW_KEYWORDS = ("webview", "jsinterface", "javascriptbridge")

        # Check activities
        for comp in self.activities:
            cl = comp.lower()
            if any(kw in cl for kw in _WEBVIEW_KEYWORDS):
                return True

        # Check services
        for comp in self.services:
            cl = comp.lower()
            if any(kw in cl for kw in _WEBVIEW_KEYWORDS):
                return True

        # Check providers
        for comp in self.providers:
            cl = comp.lower()
            if any(kw in cl for kw in _WEBVIEW_KEYWORDS):
                return True

        # Fallback: try raw XML scan via androguard's element access
        apk = self._get_apk_obj()
        if apk is not None:
            try:
                xml_str: str = ""
                # androguard may expose get_android_manifest_xml() returning lxml Element
                manifest_el = apk.get_android_manifest_xml()
                if manifest_el is not None:
                    try:
                        import lxml.etree as etree  # type: ignore[import]

                        xml_str = etree.tostring(manifest_el, encoding="unicode")
                    except Exception:
                        xml_str = str(manifest_el)
                if xml_str:
                    low = xml_str.lower()
                    if "webview" in low or "javascriptinterface" in low:
                        return True
            except Exception:
                pass

        return False

    # ------------------------------------------------------------------
    # Custom scheme detection helper (used by ToolPrefilter)
    # ------------------------------------------------------------------

    def has_custom_scheme(self) -> bool:
        """Return True if any intent-filter declares a non-http/https data scheme."""
        _BUILTIN_SCHEMES = frozenset({"http", "https", "ftp", "content", "file", "market"})

        apk = self._get_apk_obj()
        if apk is None:
            return False

        # Mapping: singular component type → androguard getter method name
        _GETTER_MAP = {
            "activity": "get_activities",
            "service": "get_services",
            "receiver": "get_receivers",
        }
        try:
            for component_type, getter_name in _GETTER_MAP.items():
                try:
                    getter = getattr(apk, getter_name)
                    components = getter()
                except Exception:
                    continue
                for comp in components or []:
                    try:
                        filters = apk.get_intent_filters(component_type, comp)
                    except Exception:
                        continue
                    # filters is a dict like {"action": [...], "data": [...]}
                    data_nodes = filters.get("data", [])
                    for data in data_nodes if isinstance(data_nodes, list) else [data_nodes]:
                        if isinstance(data, dict):
                            scheme = data.get("scheme", "") or ""
                        elif isinstance(data, str):
                            scheme = data
                        else:
                            continue
                        scheme = scheme.lower().strip()
                        if scheme and scheme not in _BUILTIN_SCHEMES:
                            return True
        except Exception as exc:
            logger.debug("APKParseCache.has_custom_scheme: error — %s", exc)

        return False

    # ------------------------------------------------------------------
    # C2-W5: framework detection helpers (lazy, cached via _UNSET pattern)
    # ------------------------------------------------------------------

    def is_flutter_app(self) -> bool:
        """Return True if the APK contains Flutter markers (libflutter.so / libapp.so)."""
        if self._is_flutter is not _UNSET:
            return bool(self._is_flutter)
        self._is_flutter = False
        apk = self._get_apk_obj()
        if apk is not None:
            try:
                files = apk.get_files() or []
                for f in files:
                    name = str(f)
                    if "libflutter.so" in name or "libapp.so" in name:
                        self._is_flutter = True
                        break
            except Exception as exc:
                logger.debug("APKParseCache.is_flutter_app: error — %s", exc)
        return bool(self._is_flutter)

    def is_unity_app(self) -> bool:
        """Return True if the APK contains Unity markers (libunity/libil2cpp or assets/bin)."""
        if self._is_unity is not _UNSET:
            return bool(self._is_unity)
        self._is_unity = False
        apk = self._get_apk_obj()
        if apk is not None:
            try:
                files = apk.get_files() or []
                for f in files:
                    name = str(f)
                    if (
                        "libunity" in name
                        or "libil2cpp" in name
                        or name.startswith("assets/bin/Data/")
                    ):
                        self._is_unity = True
                        break
            except Exception as exc:
                logger.debug("APKParseCache.is_unity_app: error — %s", exc)
        return bool(self._is_unity)

    def uses_firebase(self) -> bool:
        """Return True if Firebase integration markers are present."""
        if self._uses_firebase is not _UNSET:
            return bool(self._uses_firebase)
        self._uses_firebase = False
        apk = self._get_apk_obj()
        if apk is not None:
            try:
                files = apk.get_files() or []
                for f in files:
                    name = str(f)
                    if (
                        "google-services.json" in name
                        or "firebase" in name.lower()
                        or name.endswith("firebase-common.jar")
                    ):
                        self._uses_firebase = True
                        break
            except Exception as exc:
                logger.debug("APKParseCache.uses_firebase: error — %s", exc)
        return bool(self._uses_firebase)


# ---------------------------------------------------------------------------
# ToolPrefilter
# ---------------------------------------------------------------------------


class ToolPrefilter:
    """Rule-based tool skip-set generator.

    Each rule is an independent method that returns the set of tool names
    to skip (given the tool names present in the scan). The aggregate
    :meth:`get_skip_set` ORs all rule results, then filters to only names
    that actually exist in the supplied *tool_names* set.
    """

    # ----------------------------------------------------------------
    # Keyword sets for each rule
    # ----------------------------------------------------------------

    #: Rule 1 — no native libs
    _NATIVE_KEYWORDS: Tuple[str, ...] = (
        "native",
        "elf",
        "binary",
        "r2_",
        "lief_",
        "angr",
    )

    #: Rule 2 — no WebView
    _WEBVIEW_KEYWORDS: Tuple[str, ...] = (
        "webview",
        "js_interface",
        "deeplink",
    )

    #: Rule 3 — no Bluetooth
    _BLUETOOTH_KEYWORDS: Tuple[str, ...] = (
        "bluetooth",
        "ble_",
    )

    #: Rule 4 — no NFC
    _NFC_KEYWORDS: Tuple[str, ...] = ("nfc",)

    #: Rule 5 — no camera
    _CAMERA_KEYWORDS: Tuple[str, ...] = ("camera",)

    #: Rule 6 — no location
    _LOCATION_KEYWORDS: Tuple[str, ...] = (
        "location",
        "geofenc",
    )

    #: Rule 7 — high min SDK (legacy/deprecated tools irrelevant)
    _LEGACY_KEYWORDS: Tuple[str, ...] = (
        "legacy",
        "deprecated_api",
    )

    #: Rule 8 — no custom scheme (deeplink/scheme hijack tools irrelevant)
    _DEEPLINK_KEYWORDS: Tuple[str, ...] = (
        "deeplink",
        "scheme_hijack",
    )

    #: Rule 9 (C2-W5) — no exported components → intent hijack tools irrelevant
    _EXPORTED_KEYWORDS: Tuple[str, ...] = (
        "intent_hijack",
        "exported_component",
        "task_hijack",
    )

    #: Rule 10 (C2-W5) — no content providers → provider attack tools irrelevant
    _PROVIDER_KEYWORDS: Tuple[str, ...] = (
        "content_provider",
        "provider_leak",
        "path_traversal_provider",
    )

    #: Rule 11 (C2-W5) — no SMS/contacts permissions → leak tools irrelevant
    _SMS_CONTACTS_KEYWORDS: Tuple[str, ...] = (
        "sms_leak",
        "contacts_leak",
        "sms_fraud",
        "contact_exfil",
    )

    #: Rule 12 (C2-W5) — no storage permissions → external storage tools irrelevant
    _STORAGE_KEYWORDS: Tuple[str, ...] = (
        "external_storage",
        "storage_leak",
        "sdcard_",
    )

    #: Rule 13 (C2-W5) — not a Flutter app → flutter/dart tools irrelevant
    _FLUTTER_KEYWORDS: Tuple[str, ...] = (
        "flutter",
        "dart_",
    )

    #: Rule 14 (C2-W5) — not a Unity game → il2cpp/unity tools irrelevant
    _UNITY_KEYWORDS: Tuple[str, ...] = (
        "il2cpp",
        "unity_lua",
        "unity_asset",
    )

    #: Rule 15 (C2-W5) — no Firebase/google-services → firebase tools irrelevant
    _FIREBASE_KEYWORDS: Tuple[str, ...] = (
        "firebase",
        "google_services",
    )

    # ----------------------------------------------------------------
    # Android permission name fragments
    # ----------------------------------------------------------------

    _BLUETOOTH_PERMS = frozenset(
        {
            "android.permission.BLUETOOTH",
            "android.permission.BLUETOOTH_ADMIN",
            "android.permission.BLUETOOTH_CONNECT",
            "android.permission.BLUETOOTH_SCAN",
            "android.permission.BLUETOOTH_ADVERTISE",
        }
    )

    _NFC_PERMS = frozenset(
        {
            "android.permission.NFC",
            "android.permission.NFC_TRANSACTION_EVENT",
            "android.permission.NFC_PREFERRED_PAYMENT_INFO",
        }
    )

    _CAMERA_PERMS = frozenset(
        {
            "android.permission.CAMERA",
        }
    )

    _LOCATION_PERMS = frozenset(
        {
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
            "android.permission.ACCESS_LOCATION_EXTRA_COMMANDS",
        }
    )

    # ----------------------------------------------------------------
    # Public API
    # ----------------------------------------------------------------

    def get_skip_set(
        self,
        cache: APKParseCache,
        tool_names: Set[str],
    ) -> Set[str]:
        """Return the set of tool names that should be skipped for this APK.

        Only names that actually exist in *tool_names* are returned.

        Parameters
        ----------
        cache:
            Parsed APK metadata (results are lazily cached).
        tool_names:
            Full set of candidate tool names (e.g. from scan stages).

        Returns
        -------
        Set[str]
            Subset of *tool_names* to skip. Safe to subtract from the full set.
        """
        skip: Set[str] = set()
        skip.update(self.rule_no_native_libs(cache, tool_names))
        skip.update(self.rule_no_webview(cache, tool_names))
        skip.update(self.rule_no_bluetooth(cache, tool_names))
        skip.update(self.rule_no_nfc(cache, tool_names))
        skip.update(self.rule_no_camera(cache, tool_names))
        skip.update(self.rule_no_location(cache, tool_names))
        skip.update(self.rule_high_min_sdk(cache, tool_names))
        skip.update(self.rule_no_custom_scheme(cache, tool_names))
        skip.update(self.rule_no_exported_components(cache, tool_names))
        skip.update(self.rule_no_content_providers(cache, tool_names))
        skip.update(self.rule_no_sms_contacts(cache, tool_names))
        skip.update(self.rule_no_storage_perms(cache, tool_names))
        skip.update(self.rule_no_flutter(cache, tool_names))
        skip.update(self.rule_no_unity(cache, tool_names))
        skip.update(self.rule_no_firebase(cache, tool_names))
        # Intersect with actual tool names so we never return phantom names.
        return skip & tool_names

    # ----------------------------------------------------------------
    # Individual rules — each returns a set (not intersected yet)
    # ----------------------------------------------------------------

    def rule_no_native_libs(
        self,
        cache: APKParseCache,
        tool_names: Set[str],
    ) -> Set[str]:
        """Skip native/binary analysis tools when the APK has no .so files."""
        if cache.has_native_libs:
            return set()
        return self._match_keywords(tool_names, self._NATIVE_KEYWORDS)

    def rule_no_webview(
        self,
        cache: APKParseCache,
        tool_names: Set[str],
    ) -> Set[str]:
        """Skip WebView-related tools when no WebView usage is detected."""
        if cache.uses_webview:
            return set()
        return self._match_keywords(tool_names, self._WEBVIEW_KEYWORDS)

    def rule_no_bluetooth(
        self,
        cache: APKParseCache,
        tool_names: Set[str],
    ) -> Set[str]:
        """Skip Bluetooth tools when no BLUETOOTH permission is declared."""
        perms = cache.permissions
        has_bt = bool(perms & self._BLUETOOTH_PERMS) or any("BLUETOOTH" in p for p in perms)
        if has_bt:
            return set()
        return self._match_keywords(tool_names, self._BLUETOOTH_KEYWORDS)

    def rule_no_nfc(
        self,
        cache: APKParseCache,
        tool_names: Set[str],
    ) -> Set[str]:
        """Skip NFC tools when no NFC permission is declared."""
        perms = cache.permissions
        has_nfc = bool(perms & self._NFC_PERMS) or any("NFC" in p for p in perms)
        if has_nfc:
            return set()
        return self._match_keywords(tool_names, self._NFC_KEYWORDS)

    def rule_no_camera(
        self,
        cache: APKParseCache,
        tool_names: Set[str],
    ) -> Set[str]:
        """Skip camera tools when no CAMERA permission is declared."""
        perms = cache.permissions
        has_cam = bool(perms & self._CAMERA_PERMS) or any("CAMERA" in p for p in perms)
        if has_cam:
            return set()
        return self._match_keywords(tool_names, self._CAMERA_KEYWORDS)

    def rule_no_location(
        self,
        cache: APKParseCache,
        tool_names: Set[str],
    ) -> Set[str]:
        """Skip location tools when no LOCATION permission is declared."""
        perms = cache.permissions
        has_loc = bool(perms & self._LOCATION_PERMS) or any("LOCATION" in p for p in perms)
        if has_loc:
            return set()
        return self._match_keywords(tool_names, self._LOCATION_KEYWORDS)

    def rule_high_min_sdk(
        self,
        cache: APKParseCache,
        tool_names: Set[str],
    ) -> Set[str]:
        """Skip legacy/deprecated API tools when min_sdk >= 28."""
        if cache.min_sdk < 28:
            return set()
        return self._match_keywords(tool_names, self._LEGACY_KEYWORDS)

    def rule_no_custom_scheme(
        self,
        cache: APKParseCache,
        tool_names: Set[str],
    ) -> Set[str]:
        """Skip deeplink/scheme-hijack tools when no custom URI scheme is found."""
        if cache.has_custom_scheme():
            return set()
        return self._match_keywords(tool_names, self._DEEPLINK_KEYWORDS)

    # ----------------------------------------------------------------
    # C2-W5 expanded rules (8 → 15)
    # ----------------------------------------------------------------

    def rule_no_exported_components(
        self,
        cache: APKParseCache,
        tool_names: Set[str],
    ) -> Set[str]:
        """Skip intent-hijack tools when no exported components exist."""
        if cache.activities or cache.services or cache.receivers:
            return set()
        return self._match_keywords(tool_names, self._EXPORTED_KEYWORDS)

    def rule_no_content_providers(
        self,
        cache: APKParseCache,
        tool_names: Set[str],
    ) -> Set[str]:
        """Skip provider-attack tools when the app declares no providers."""
        if cache.providers:
            return set()
        return self._match_keywords(tool_names, self._PROVIDER_KEYWORDS)

    def rule_no_sms_contacts(
        self,
        cache: APKParseCache,
        tool_names: Set[str],
    ) -> Set[str]:
        """Skip SMS/contact leak tools when neither permission is held."""
        perms = cache.permissions
        if any("SMS" in p or "CONTACTS" in p for p in perms):
            return set()
        return self._match_keywords(tool_names, self._SMS_CONTACTS_KEYWORDS)

    def rule_no_storage_perms(
        self,
        cache: APKParseCache,
        tool_names: Set[str],
    ) -> Set[str]:
        """Skip external-storage tools when no storage permission is held."""
        perms = cache.permissions
        if any("EXTERNAL_STORAGE" in p or "MANAGE_EXTERNAL_STORAGE" in p for p in perms):
            return set()
        return self._match_keywords(tool_names, self._STORAGE_KEYWORDS)

    def rule_no_flutter(
        self,
        cache: APKParseCache,
        tool_names: Set[str],
    ) -> Set[str]:
        """Skip Flutter/Dart analysis tools for non-Flutter apps."""
        if cache.is_flutter_app():
            return set()
        return self._match_keywords(tool_names, self._FLUTTER_KEYWORDS)

    def rule_no_unity(
        self,
        cache: APKParseCache,
        tool_names: Set[str],
    ) -> Set[str]:
        """Skip Unity/il2cpp tools for non-Unity apps."""
        if cache.is_unity_app():
            return set()
        return self._match_keywords(tool_names, self._UNITY_KEYWORDS)

    def rule_no_firebase(
        self,
        cache: APKParseCache,
        tool_names: Set[str],
    ) -> Set[str]:
        """Skip Firebase misconfig tools when no Firebase integration exists."""
        if cache.uses_firebase():
            return set()
        return self._match_keywords(tool_names, self._FIREBASE_KEYWORDS)

    # ----------------------------------------------------------------
    # Internal helpers
    # ----------------------------------------------------------------

    @staticmethod
    def _match_keywords(
        tool_names: Set[str],
        keywords: Tuple[str, ...],
    ) -> Set[str]:
        """Return all names in *tool_names* that contain any keyword (substring)."""
        result: Set[str] = set()
        for name in tool_names:
            low = name.lower()
            if any(kw in low for kw in keywords):
                result.add(name)
        return result


# ----------------------------------------------------------------------
# Module-level shared instance (C2-W6: eliminate double parsing)
# ----------------------------------------------------------------------
_APK_CACHE_SINGLETON: dict = {}
_APK_CACHE_LOCK = threading.Lock()


def get_apk_parse_cache(apk_path: str) -> APKParseCache:
    """Return a shared APKParseCache for *apk_path* (dependency-injectable).

    full_scan.py previously created two instances (prefilter + context),
    parsing the same APK twice. This accessor returns one shared instance
    per (resolved path, mtime_ns, size) so both consumers reuse the same
    lazy parse. mtime_ns + size guards against same-second rewrites on
    coarse-mtime filesystems (T2b 2LLM fix).

    Tests can clear the singleton via ``_APK_CACHE_SINGLETON.clear()`` or
    bypass it by constructing APKParseCache directly.
    """
    st = os.stat(apk_path)
    key = f"{os.path.abspath(apk_path)}:{st.st_mtime_ns}:{st.st_size}"
    with _APK_CACHE_LOCK:
        cache = _APK_CACHE_SINGLETON.get(key)
        if cache is None:
            cache = APKParseCache(apk_path)
            _APK_CACHE_SINGLETON[key] = cache
        return cache
