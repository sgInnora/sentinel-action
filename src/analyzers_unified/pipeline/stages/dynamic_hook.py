"""
DynamicHookStage - Frida 动态 Hook
=====================================

Stage 4: 基于静态分析结果自动生成和执行 Frida Hook。
复用 FridaSessionManager + FridaLauncher。
"""

from __future__ import annotations

import os
from typing import Any, Dict, Optional

import structlog

from ..context import WEB3_PROFILES as _WEB3_PROFILES
from ..context import HookResult, PipelineContext
from .base import BasePipelineStage


try:
    from ...binary.dynamic.frida_session_manager import FridaSessionManager

    HAS_FRIDA_MANAGER = True
except ImportError:
    FridaSessionManager = None
    HAS_FRIDA_MANAGER = False

try:
    from ...dynamic_analyzer.android_dynamic.apex_ca_injector import ApexCAInjector

    HAS_CA_INJECTOR = True
except ImportError:
    ApexCAInjector = None
    HAS_CA_INJECTOR = False

try:
    from ...formats.apk.web3_mobile_probe import Web3Probe

    HAS_WEB3_PROBE = True
except ImportError:
    Web3Probe = None
    HAS_WEB3_PROBE = False

try:
    from ...formats.apk.web3_mobile_probe.mwa_probe_client import (
        MWAProbeClient,
        WsTransport,
        make_ws_transport,
    )

    HAS_MWA_PROBE_CLIENT = True
except ImportError:  # pragma: no cover
    MWAProbeClient = None  # type: ignore[assignment,misc]
    WsTransport = None  # type: ignore[assignment]
    make_ws_transport = None  # type: ignore[assignment]
    HAS_MWA_PROBE_CLIENT = False

from src.infrastructure.frida.stnel_global import get_frida_module


frida = get_frida_module()
HAS_FRIDA = frida is not None


class DynamicHookStage(BasePipelineStage):
    name = "dynamic_hook"
    description = "Dynamic analysis using Frida hooks"

    def should_skip(self, context: PipelineContext) -> bool:
        if super().should_skip(context):
            return True
        # P2-2: web3/wallet/defi profiles run this stage even without a device — the
        # web3 probe (static MWA detection + audit) and conditional CA setup do not
        # require Frida. The Frida hooking inside execute() still degrades gracefully.
        if getattr(context.config, "target_profile", "generic") in _WEB3_PROFILES:
            return False
        if not context.config.enable_dynamic:
            self.logger.info("Dynamic analysis disabled (no device)")
            return True
        if not HAS_FRIDA:
            self.logger.warning("Frida not available, skipping dynamic analysis")
            return True
        return False

    async def execute(self, context: PipelineContext) -> PipelineContext:
        # P1-5: the web3 probe (MWA detection + static audit) runs at the start of this
        # stage, independent of FridaSessionManager availability. NOTE: this stage is
        # itself gated by should_skip() (enable_dynamic + DEEP mode), so the web3 audit
        # runs as part of a dynamic engagement; device-independent web3 routing for
        # static-only modes is P2-2 (target_profile). If an MWA/wallet target is hit and
        # MITM is configured, inject a CA before hooking and guarantee teardown after.
        web3_summary = self._run_web3_probe(context)
        ca_state = await self.pre_hook_setup(context, web3_summary)
        try:
            try:
                await self._run_blind_sign_probe(context, web3_summary, ca_state)
            except Exception as _bsp_exc:  # noqa: BLE001
                self.logger.warning("blind_sign_probe.unhandled: %s", _bsp_exc)
            if not HAS_FRIDA_MANAGER:
                self.logger.warning("FridaSessionManager not available")
                return await self._generate_hook_scripts_only(context)

            _hvt_fn = getattr(context, "get_high_value_targets", None)
            high_value = _hvt_fn() if callable(_hvt_fn) else []
            if not high_value:
                self.logger.info("No high-value targets for dynamic analysis")
                return context

            self.logger.info(f"Hooking {len(high_value)} high-value targets")

            try:
                manager = FridaSessionManager()
                package = context.package_name or context.config.extra_options.get(
                    "package_name", ""
                )

                # 注册 Frida 临时目录供 Pipeline 统一清理
                if hasattr(manager, "script_dir") and manager.script_dir:
                    context.register_temp_dir(str(manager.script_dir))

                if not package:
                    self.logger.warning("No package name for Frida attach")
                    return await self._generate_hook_scripts_only(context)

                session_result = await self._run_frida_session(
                    manager, package, high_value, context
                )
                if session_result:
                    # merge (not replace) so web3_probe / ca_injection entries survive
                    context.runtime_data.update(session_result)
            except Exception as e:
                self.logger.error(f"Dynamic analysis failed: {e}")

            return context
        finally:
            if ca_state:
                self._teardown_ca(ca_state)

    # ── P1-5: web3 probe + MITM CA setup ───────────────────────────────────────
    def _run_web3_probe(self, context: PipelineContext) -> Dict[str, Any]:
        """Detect an MWA/Solana wallet target and run the static web3 audit suite.
        Independent of Frida — needs no device. Records a summary in runtime_data."""
        if not HAS_WEB3_PROBE:
            summary: Dict[str, Any] = {"mwa_detected": False, "backend_status": "unavailable"}
        else:
            try:
                summary = Web3Probe().run(context)
            except Exception as e:  # never let the probe break the stage
                self.logger.error(f"Web3 probe failed: {e}")
                summary = {"mwa_detected": False, "backend_status": "error", "error": str(e)}
        context.runtime_data["web3_probe"] = summary
        if summary.get("mwa_detected"):
            self.logger.info(
                f"MWA target detected (scheme={summary.get('scheme')}, "
                f"source={summary.get('source')}); web3 probe launched, "
                f"{summary.get('static_findings', 0)} static findings"
            )
        return summary

    async def pre_hook_setup(
        self, context: PipelineContext, web3_summary: Optional[Dict[str, Any]] = None
    ) -> Optional[Dict[str, Any]]:
        """Inject a MITM CA before hooking when configured. Returns teardown state
        (or None if nothing was injected). CA injection requires a device serial +
        ca path AND an explicit ``enable_mitm`` flag or a detected MWA target."""
        if not HAS_CA_INJECTOR:
            return None
        opts = context.config.extra_options or {}
        serial = opts.get("device_serial") or opts.get("serial")
        ca_path = opts.get("mitm_ca_path")
        # Layer 1.5 conditional CA: a wallet/web3 profile, an explicit enable_mitm flag,
        # or a detected MWA target each justify MITM CA injection (when a device + ca exist).
        web3_profile = getattr(context.config, "target_profile", "generic") in _WEB3_PROFILES
        want_mitm = (
            bool(opts.get("enable_mitm"))
            or bool((web3_summary or {}).get("mwa_detected"))
            or web3_profile
        )
        if not (serial and ca_path and want_mitm):
            return None
        if not os.path.isfile(ca_path):
            self.logger.warning(f"mitm_ca_path not found: {ca_path}")
            return None
        try:
            injector = ApexCAInjector()
            package = context.package_name or opts.get("package_name") or None
            result = injector.inject(serial, ca_path, target_package=package)
            self.logger.info(f"MITM CA injection ok={result.ok} hash={result.ca_hash}")
            if result.ok:
                # anti-deception: only record an execution_proof when injection succeeded
                context.runtime_data["ca_injection"] = result.execution_proof()
                return {"injector": injector, "serial": serial, "ca_hash": result.ca_hash}
            # failure is recorded under a DISTINCT key so no consumer mistakes it for proof
            context.runtime_data["ca_injection_failed"] = {
                "ok": False,
                "ca_hash": result.ca_hash,
                "detail": result.detail,
            }
        except Exception as e:
            self.logger.error(f"CA injection failed: {e}")
        return None

    def _teardown_ca(self, ca_state: Dict[str, Any]) -> None:
        """Restore the device trust store after dynamic analysis."""
        try:
            ok = ca_state["injector"].teardown(ca_state["serial"], ca_state["ca_hash"])
            self.logger.info(f"MITM CA teardown ok={ok}")
        except Exception as e:
            self.logger.error(f"CA teardown failed: {e}")

    async def _run_frida_session(
        self, manager: Any, package: str, targets: list, context: PipelineContext
    ) -> Dict[str, Any]:
        """执行 Frida 会话。"""
        try:
            result = manager.run_analysis(
                package_name=package,
                analysis_types=["api_monitor", "crypto_trace"],
            )
            if isinstance(result, dict):
                for api_call in result.get("api_calls", []):
                    context.hook_results.append(
                        HookResult(
                            function_name=api_call.get("function", ""),
                            hook_type="intercept",
                            captured_data=[api_call],
                        )
                    )
                return result
        except Exception as e:
            self.logger.error(f"Frida session error: {e}")
        return {}

    async def _generate_hook_scripts_only(self, context: PipelineContext) -> PipelineContext:
        """当无法动态执行时，只生成 Hook 脚本供用户手动使用。"""
        _hvt_fn = getattr(context, "get_high_value_targets", None)
        high_value = _hvt_fn() if callable(_hvt_fn) else []
        scripts = []

        for func in high_value[:20]:  # 最多 20 个
            script = self._generate_interceptor(func.name, func.address)
            scripts.append({"function": func.name, "script": script})

        if scripts:
            context.runtime_data["generated_hook_scripts"] = scripts
            self.logger.info(f"Generated {len(scripts)} hook scripts for manual use")

        return context

    def _generate_interceptor(self, func_name: str, address: int) -> str:
        """生成 Frida Interceptor.attach 脚本。"""
        return f"""// Auto-generated hook for {func_name}
Interceptor.attach(ptr('0x{address:x}'), {{
    onEnter: function(args) {{
        console.log('[+] {func_name} called');
        console.log('    arg0: ' + args[0]);
        console.log('    arg1: ' + args[1]);
        console.log('    arg2: ' + args[2]);
    }},
    onLeave: function(retval) {{
        console.log('    retval: ' + retval);
    }}
}});"""

    # ── BlindSign runtime probe (Gap #5) ────────────────────────────────────────
    async def _run_blind_sign_probe(
        self,
        context: PipelineContext,
        web3_summary: Dict[str, Any],
        ca_state: Optional[Dict[str, Any]],
    ) -> None:
        """Runtime-verify WEB3-WALLET_SIGNMESSAGE_NO_AUTH candidates via live WS sign test."""
        import asyncio

        log = structlog.get_logger(__name__)

        if not web3_summary.get("mwa_detected"):
            return

        candidates = [
            v
            for v in context.vulnerabilities
            if v.vuln_id.startswith("WEB3-WALLET_SIGNMESSAGE_NO_AUTH")
        ]
        if not candidates:
            return

        opts = context.config.extra_options or {}
        serial: Optional[str] = opts.get("device_serial") or opts.get("serial")
        if not serial:
            log.info("blind_sign_probe.skip", reason="no device_serial in extra_options")
            return

        port: int = int(opts.get("mwa_probe_port", 49327))

        if not HAS_MWA_PROBE_CLIENT or WsTransport is None:
            log.warning(
                "blind_sign_probe.skip",
                reason="websocket-client or mwa_probe_client not available",
            )
            return

        # Build optional auto-confirm fn from LLMUIDriver if available
        confirm_fn = None
        try:
            from ...formats.apk.web3_mobile_probe.llm_ui_driver import (
                LLMUIDriver,  # type: ignore[import]
            )

            if opts.get("mwa_auto_confirm") and serial:
                driver = LLMUIDriver(serial=serial)

                def _auto_confirm() -> None:
                    driver.tap_confirm()

                confirm_fn = _auto_confirm
        except Exception:  # noqa: BLE001
            pass  # confirm_fn stays None → needs human confirm

        loop = asyncio.get_event_loop()
        try:
            result = await loop.run_in_executor(
                None,
                lambda: self._do_sign_test(serial, port, candidates, confirm_fn, opts),
            )
        except Exception as exc:  # noqa: BLE001
            log.warning("blind_sign_probe.error", error=str(exc))
            # Leave candidates.verified = False (honest degradation)
            return

        # Honest backend_status propagation
        handshake: bool = bool(result and result.get("handshake"))
        probe_data: Dict[str, Any] = {
            "backend_status": "real" if handshake else "unavailable",
            "handshake": handshake,
            "execution_proof": result.get("execution_proof") if result else None,
        }
        if not hasattr(context, "runtime_data") or context.runtime_data is None:
            context.runtime_data = {}
        context.runtime_data["blind_sign_probe"] = probe_data

        if handshake:
            for vuln in candidates:
                vuln.verified = True
            log.info(
                "blind_sign_probe.verified",
                count=len(candidates),
                backend_status="real",
            )
        else:
            log.info(
                "blind_sign_probe.unavailable",
                reason="handshake=False or connect timeout",
                backend_status="unavailable",
            )

    def _do_sign_test(
        self,
        serial: str,
        port: int,
        candidates: list,
        confirm_fn: Optional[Any],
        opts: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Synchronous sign test — runs in executor thread."""
        client = MWAProbeClient(serial=serial, port=port)
        triggered = client.trigger_association()
        if not triggered:
            return {"handshake": False, "execution_proof": None}

        transport = make_ws_transport(serial=serial, port=port)
        try:
            addresses_b64 = opts.get("mwa_test_addresses", [])
            payloads_b64 = opts.get("mwa_test_payloads", [])
            result = client.run_sign_test(
                transport=transport,
                addresses_b64=addresses_b64,
                payloads_b64=payloads_b64,
                confirm_fn=confirm_fn,
            )
        finally:
            transport.close()
        return result.to_dict()

    def _get_result_summary(self, context: PipelineContext) -> str:
        scripts_count = len(context.runtime_data.get("generated_hook_scripts", []))
        web3 = context.runtime_data.get("web3_probe", {})
        web3_part = ""
        if web3.get("mwa_detected"):
            web3_part = f", MWA target: {web3.get('static_findings', 0)} web3 findings"
        return (
            f"Hooks executed: {len(context.hook_results)}, "
            f"Scripts generated: {scripts_count}{web3_part}"
        )
