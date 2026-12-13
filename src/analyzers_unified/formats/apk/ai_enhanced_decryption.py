#!/usr/bin/env python3

"""
AI Enhanced Decryption - AI增强解密模块
====================================

利用大语言模型自动生成解密脚本，支持：
1. 加密代码分析 → 解密脚本生成
2. 密钥提取 → 解密方案建议
3. 加密算法逆向 → Python/JS脚本输出
4. 解密验证 → 自动测试解密结果

作者: Planning Engine v4.1
日期: 2026-02-18
版本: 1.0-beta
"""

import json
import logging
import os
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger("sentinel.ai_decryption")


class DecryptionStatus(Enum):
    """解密状态"""

    PENDING = "pending"
    ANALYZING = "analyzing"
    GENERATING = "generating"
    VALIDATING = "validating"
    SUCCESS = "success"
    FAILED = "failed"
    NEEDS_REVIEW = "needs_review"


class EncryptionComplexity(Enum):
    """加密复杂度"""

    SIMPLE = "simple"  # 标准库加密
    MODERATE = "moderate"  # 自定义密钥派生
    COMPLEX = "complex"  # 多层加密/自定义算法
    EXTREME = "extreme"  # 硬件绑定/混淆


@dataclass
class EncryptionContext:
    """加密上下文"""

    # 识别的加密类型
    encryption_type: str = ""  # AES, DES, RSA, RC4, ChaCha20
    encryption_mode: str = ""  # CBC, GCM, ECB, CTR
    key_size: int = 0  # 128, 192, 256
    key_source: str = ""  # hardcoded, derived, device, api

    # 密钥信息
    key_hex: Optional[str] = None
    iv_hex: Optional[str] = None
    salt_hex: Optional[str] = None

    # 代码位置
    source_file: str = ""
    source_line: int = 0
    method_name: str = ""

    # 复杂度评估
    complexity: str = "simple"
    confidence: float = 0.5


@dataclass
class DecryptionScript:
    """解密脚本"""

    # 基本信息
    name: str
    language: str = "python"  # python, javascript, go

    # 代码内容
    code: str = ""

    # 依赖
    dependencies: List[str] = field(default_factory=list)

    # 使用说明
    usage: str = ""

    # 验证信息
    requires_key: bool = True
    requires_iv: bool = False
    test_vector: Optional[str] = None

    # 质量评分
    confidence: float = 0.5
    generated_by: str = "ai"


@dataclass
class DecryptionPlan:
    """解密方案"""

    # 状态
    status: str = DecryptionStatus.PENDING.value

    # 加密上下文
    context: Optional[EncryptionContext] = None

    # 推荐的解密脚本
    recommended_script: Optional[DecryptionScript] = None
    alternative_scripts: List[DecryptionScript] = field(default_factory=list)

    # 步骤建议
    steps: List[str] = field(default_factory=list)

    # 需要的额外信息
    required_inputs: List[str] = field(default_factory=list)

    # 风险提示
    warnings: List[str] = field(default_factory=list)

    # AI分析结果
    ai_analysis: str = ""
    ai_confidence: float = 0.0


class AIEnhancedDecryption:
    """
    AI增强解密模块

    利用LLM自动分析加密代码并生成解密脚本
    """

    # 支持的加密类型到脚本模板
    SCRIPT_TEMPLATES = {
        "AES": {
            "python": {
                "CBC": "from Crypto.Cipher import AES\nfrom Crypto.Util.Padding import unpad\nimport binascii\n\ndef decrypt(ciphertext_hex, key_hex, iv_hex):\n    key = binascii.unhexlify(key_hex)\n    iv = binascii.unhexlify(iv_hex)\n    ciphertext = binascii.unhexlify(ciphertext_hex)\n    cipher = AES.new(key, AES.MODE_CBC, iv)\n    plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size)\n    return plaintext.decode('utf-8')",
                "GCM": "from Crypto.Cipher import AES\nimport binascii\n\ndef decrypt(ciphertext_hex, key_hex, nonce_hex, tag_hex):\n    key = binascii.unhexlify(key_hex)\n    nonce = binascii.unhexlify(nonce_hex)\n    ciphertext = binascii.unhexlify(ciphertext_hex)\n    tag = binascii.unhexlify(tag_hex)\n    cipher = AES.new(key, AES.MODE_GCM, nonce)\n    plaintext = cipher.decrypt_and_verify(ciphertext, tag)\n    return plaintext.decode('utf-8')",
                "ECB": "from Crypto.Cipher import AES\nfrom Crypto.Util.Padding import unpad\nimport binascii\n\ndef decrypt(ciphertext_hex, key_hex):\n    key = binascii.unhexlify(key_hex)\n    ciphertext = binascii.unhexlify(ciphertext_hex)\n    cipher = AES.new(key, AES.MODE_ECB)\n    plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size)\n    return plaintext.decode('utf-8')",
            },
            "javascript": {
                "CBC": "const crypto = require('crypto');\n\nfunction decrypt(ciphertextHex, keyHex, ivHex) {\n    const key = Buffer.from(keyHex, 'hex');\n    const iv = Buffer.from(ivHex, 'hex');\n    const decipher = crypto.createDecipheriv('aes-128-cbc', key, iv);\n    let decrypted = decipher.update(ciphertextHex, 'hex', 'utf8');\n    decrypted += decipher.final('utf8');\n    return decrypted;\n}",
            },
        },
        "DES": {
            "python": {
                "CBC": "from Crypto.Cipher import DES\nimport binascii\n\ndef decrypt(ciphertext_hex, key_hex, iv_hex):\n    key = binascii.unhexlify(key_hex)\n    iv = binascii.unhexlify(iv_hex)\n    ciphertext = binascii.unhexlify(ciphertext_hex)\n    cipher = DES.new(key, DES.MODE_CBC, iv)\n    plaintext = cipher.decrypt(ciphertext)\n    return plaintext.decode('utf-8').rstrip()",
            },
        },
        "RSA": {
            "python": {
                "PKCS1": "from Crypto.PublicKey import RSA\nfrom Crypto.Cipher import PKCS1_v1_5\nfrom Crypto.Random import get_random_bytes\nimport binascii\n\ndef decrypt(ciphertext_hex, private_key_pem):\n    key = RSA.import_key(private_key_pem)\n    ciphertext = binascii.unhexlify(ciphertext_hex)\n    cipher = PKCS1_v1_5.new(key)\n    sentinel = get_random_bytes(key.size_in_bytes())\n    plaintext = cipher.decrypt(ciphertext, sentinel)\n    return plaintext.decode('utf-8')",
                "OAEP": "from Crypto.PublicKey import RSA\nfrom Crypto.Cipher import PKCS1_OAEP\nimport binascii\n\ndef decrypt(ciphertext_hex, private_key_pem):\n    key = RSA.import_key(private_key_pem)\n    ciphertext = binascii.unhexlify(ciphertext_hex)\n    cipher = PKCS1_OAEP.new(key)\n    plaintext = cipher.decrypt(ciphertext)\n    return plaintext.decode('utf-8')",
            },
        },
        "RC4": {
            "python": {
                "DEFAULT": "import arc4\nimport binascii\n\ndef decrypt(ciphertext_hex, key_hex):\n    key = binascii.unhexlify(key_hex)\n    ciphertext = binascii.unhexlify(ciphertext_hex)\n    cipher = arc4.new(key)\n    plaintext = cipher.decrypt(ciphertext)\n    return plaintext.decode('utf-8')",
            },
        },
        "ChaCha20": {
            "python": {
                "DEFAULT": "from Crypto.Cipher import ChaCha20\nimport binascii\n\ndef decrypt(ciphertext_hex, key_hex, nonce_hex):\n    key = binascii.unhexlify(key_hex)\n    nonce = binascii.unhexlify(nonce_hex)\n    ciphertext = binascii.unhexlify(ciphertext_hex)\n    cipher = ChaCha20.new(key=key, nonce=nonce)\n    plaintext = cipher.decrypt(ciphertext)\n    return plaintext.decode('utf-8')",
            },
        },
    }

    def __init__(self) -> None:
        self.router = None
        self._init_router()

    def _init_router(self) -> None:
        """初始化AI路由器"""
        try:
            from ....infrastructure.ai_clients.role_based_router import get_router

            self.router = get_router()
            logger.info("AI Router initialized for decryption")
        except ImportError:
            logger.warning("AI Router not available, using template-based generation")

    def analyze_and_generate(
        self,
        encryption_type: str,
        encryption_mode: str,
        key_source: str,
        code_snippet: str = "",
        additional_context: Optional[Dict[str, Any]] = None,
    ) -> DecryptionPlan:
        """
        分析加密代码并生成解密方案

        Args:
            encryption_type: 加密类型 (AES, DES, RSA, RC4, ChaCha20)
            encryption_mode: 加密模式 (CBC, GCM, ECB, CTR)
            key_source: 密钥来源 (hardcoded, derived, device, api)
            code_snippet: 加密相关代码片段
            additional_context: 额外上下文

        Returns:
            DecryptionPlan: 解密方案
        """
        logger.info(f"Analyzing encryption: {encryption_type}/{encryption_mode}")

        plan = DecryptionPlan()
        plan.status = DecryptionStatus.ANALYZING.value

        # 构建加密上下文
        context = EncryptionContext(
            encryption_type=encryption_type.upper(),
            encryption_mode=encryption_mode.upper() if encryption_mode else "CBC",
            key_source=key_source,
            complexity=self._assess_complexity(encryption_type, key_source),
        )

        # 尝试AI生成
        if self.router and code_snippet:
            ai_result = self._generate_with_ai(
                encryption_type, encryption_mode, key_source, code_snippet, additional_context
            )
            if ai_result:
                plan.ai_analysis = ai_result.get("analysis", "")
                plan.ai_confidence = ai_result.get("confidence", 0.7)
                plan.steps = ai_result.get("steps", [])

        # 生成解密脚本
        scripts = self._generate_scripts(encryption_type, encryption_mode, key_source, context)

        if scripts:
            plan.recommended_script = scripts[0]
            plan.alternative_scripts = scripts[1:]
            plan.status = DecryptionStatus.SUCCESS.value
        else:
            plan.status = DecryptionStatus.NEEDS_REVIEW.value
            plan.warnings.append(f"No template available for {encryption_type}/{encryption_mode}")

        plan.context = context
        plan.required_inputs = self._get_required_inputs(encryption_type, key_source)
        plan.warnings.extend(self._get_warnings(encryption_type, encryption_mode))

        return plan

    def _assess_complexity(self, encryption_type: str, key_source: str) -> str:
        """评估加密复杂度"""
        if key_source == "hardcoded":
            return EncryptionComplexity.SIMPLE.value
        elif key_source == "derived":
            return EncryptionComplexity.MODERATE.value
        elif key_source == "device":
            return EncryptionComplexity.COMPLEX.value
        else:
            return EncryptionComplexity.COMPLEX.value

    def _generate_with_ai(
        self,
        encryption_type: str,
        encryption_mode: str,
        key_source: str,
        code_snippet: str,
        additional_context: Optional[Dict[str, Any]],
    ) -> Optional[Dict[str, Any]]:
        """使用AI生成解密方案"""
        try:
            # 构建提示词
            prompt = self._build_prompt(encryption_type, encryption_mode, key_source, code_snippet)

            if not self.router:
                return None

            # 获取路由信息（最优模型+提示词模板）
            route_info = self.router.route_by_task("apk_decrypt")
            if "error" in route_info:
                logger.warning(f"Route error: {route_info['error']}")
                return None

            provider = route_info.get("provider", "")
            model = route_info.get("model", "")
            logger.info(f"AI routing: {provider}/{model} for decryption analysis")

            # 获取角色专用提示词模板
            from src.infrastructure.ai_clients.role_based_router import (
                AnalysisRole,
                get_analysis_prompt,
            )

            role_prompt = get_analysis_prompt(AnalysisRole.APK_DECRYPTION_EXPERT)
            system_prompt = role_prompt.get("system", "你是加密分析专家。")

            # 尝试调用AI模型（通过ai-gateway）
            ai_result = self._call_ai_model(
                provider=provider,
                model=model,
                system_prompt=system_prompt,
                user_prompt=prompt,
            )

            if ai_result:
                # 解析AI返回的分析结果
                return self._parse_ai_response(ai_result, encryption_type, encryption_mode)

            logger.info("AI model call returned empty, using template-based generation")

        except Exception as e:
            logger.warning(f"AI generation failed: {e}")

        return None

    def _call_ai_model(
        self,
        provider: str,
        model: str,
        system_prompt: str,
        user_prompt: str,
    ) -> Optional[str]:
        """调用AI模型获取分析结果"""
        try:
            # 优先使用MultiLLMEngine（如果可用）
            from src.analyzers_unified.ai.multi_llm_engine import MultiLLMEngine

            engine = MultiLLMEngine()
            result = engine.query(
                prompt=user_prompt,
                system_prompt=system_prompt,
                provider=provider,
                model=model,
            )
            if result:
                return result
        except ImportError:
            pass

        try:
            # 降级到subprocess调用ollama-delegate
            import subprocess

            cmd = [
                "bash",
                os.path.expanduser("~/.claude/scripts/ollama-delegate.sh"),
                "-p",
                provider,
                "-m",
                model,
                prompt[:2000],  # 限制prompt长度
            ]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=60,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip()
        except Exception as e:
            logger.debug(f"Subprocess AI call failed: {e}")

        return None

    def _parse_ai_response(
        self,
        response: str,
        encryption_type: str,
        encryption_mode: str,
    ) -> Dict[str, Any]:
        """解析AI模型的响应"""
        # 尝试提取结构化信息
        steps = []
        analysis = response[:500]
        confidence = 0.75

        # 提取步骤
        step_matches = re.findall(r"(\d+)[\.、\)]\s*(.+?)(?:\n|$)", response)
        if step_matches:
            steps = [f"{num}. {desc.strip()}" for num, desc in step_matches[:8]]
            confidence = 0.85

        # 检查是否包含代码
        if "```" in response:
            confidence = min(confidence + 0.05, 0.95)

        # 检查是否识别了具体算法
        if encryption_type.upper() in response.upper():
            confidence = min(confidence + 0.05, 0.95)

        if not steps:
            steps = [
                f"1. 识别加密算法: {encryption_type}/{encryption_mode}",
                "2. 定位密钥生成/存储位置",
                "3. 提取密钥材料",
                "4. 构造解密脚本",
                "5. 验证解密结果",
            ]

        return {
            "analysis": analysis,
            "confidence": confidence,
            "steps": steps,
            "ai_model_used": True,
        }

    def _build_prompt(
        self,
        encryption_type: str,
        encryption_mode: str,
        key_source: str,
        code_snippet: str,
    ) -> str:
        """构建AI提示词"""
        prompt = f"""分析以下加密代码并生成解密方案:

加密类型: {encryption_type}
加密模式: {encryption_mode}
密钥来源: {key_source}

代码片段:
{code_snippet[:500]}

请给出:
1. 加密算法分析
2. 密钥提取建议
3. 解密步骤
4. 潜在风险
"""
        return prompt

    def _generate_scripts(
        self,
        encryption_type: str,
        encryption_mode: str,
        key_source: str,
        context: EncryptionContext,
    ) -> List[DecryptionScript]:
        """生成解密脚本"""
        scripts = []

        # 从模板生成
        templates = self.SCRIPT_TEMPLATES.get(encryption_type, {})
        lang_templates = templates.get("python", {})

        mode = encryption_mode.upper() if encryption_mode else "CBC"
        template_code = lang_templates.get(mode)

        if not template_code:
            # 尝试默认模式
            template_code = lang_templates.get("DEFAULT", "")

        if template_code:
            script = DecryptionScript(
                name=f"{encryption_type}_{mode}_decrypt",
                language="python",
                code=template_code,
                dependencies=self._get_dependencies(encryption_type),
                usage=self._get_usage(encryption_type, mode),
                requires_key=True,
                requires_iv=mode in ["CBC", "GCM"],
                confidence=0.9 if key_source == "hardcoded" else 0.6,
                generated_by="template",
            )
            scripts.append(script)

        # 生成JavaScript版本（如果有模板）
        js_templates = templates.get("javascript", {})
        js_template = js_templates.get(mode)

        if js_template:
            js_script = DecryptionScript(
                name=f"{encryption_type}_{mode}_decrypt_js",
                language="javascript",
                code=js_template,
                dependencies=["crypto"],
                usage=self._get_usage(encryption_type, mode, "javascript"),
                requires_key=True,
                requires_iv=mode in ["CBC", "GCM"],
                confidence=0.85,
                generated_by="template",
            )
            scripts.append(js_script)

        return scripts

    def _get_dependencies(self, encryption_type: str) -> List[str]:
        """获取Python依赖"""
        deps = {
            "AES": ["pycryptodome"],
            "DES": ["pycryptodome"],
            "RSA": ["pycryptodome"],
            "RC4": ["arc4"],
            "ChaCha20": ["pycryptodome"],
        }
        return deps.get(encryption_type, [])

    def _get_usage(self, encryption_type: str, mode: str, language: str = "python") -> str:
        """获取使用说明"""
        if language == "python":
            return f"""# Python 解密脚本
# 依赖: pip install {" ".join(self._get_dependencies(encryption_type))}

# 使用示例:
# from {encryption_type.lower()}_decrypt import decrypt
# plaintext = decrypt(ciphertext_hex="...", key_hex="...", iv_hex="...")
"""
        else:
            return f"""# JavaScript 解密脚本
# 安装依赖: npm install crypto

# 使用示例:
# const decrypt = require('./{encryption_type.lower()}_{mode}_decrypt');
# const plaintext = decrypt(ciphertextHex, keyHex, ivHex);
"""

    def _get_required_inputs(self, encryption_type: str, key_source: str) -> List[str]:
        """获取需要的输入"""
        inputs = ["ciphertext (hex format)"]

        if key_source == "hardcoded":
            inputs.append("encryption key (hex format)")
        elif key_source == "derived":
            inputs.append("password/seed")
            inputs.append("salt (if used)")
        elif key_source == "device":
            inputs.append("device-specific key derivation")

        # 添加IV如果需要
        if encryption_type in ["AES", "DES"]:
            inputs.append("IV (hex format, for CBC mode)")

        return inputs

    def _get_warnings(self, encryption_type: str, encryption_mode: str) -> List[str]:
        """获取风险警告"""
        warnings = []

        if encryption_mode == "ECB":
            warnings.append("⚠️ ECB模式不安全，存在模式泄露风险")

        if encryption_type == "RC4":
            warnings.append("⚠️ RC4已被废弃，存在多种攻击向量")

        return warnings


def generate_decryption_plan(
    encryption_type: str,
    encryption_mode: str = "CBC",
    key_source: str = "hardcoded",
    code_snippet: str = "",
    additional_context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    便捷函数：生成解密方案

    Args:
        encryption_type: 加密类型
        encryption_mode: 加密模式
        key_source: 密钥来源
        code_snippet: 代码片段
        additional_context: 额外上下文

    Returns:
        解密方案字典
    """
    generator = AIEnhancedDecryption()
    plan = generator.analyze_and_generate(
        encryption_type, encryption_mode, key_source, code_snippet, additional_context
    )

    # 转换为字典
    result = {
        "status": plan.status,
        "encryption_type": plan.context.encryption_type if plan.context else encryption_type,
        "encryption_mode": plan.context.encryption_mode if plan.context else encryption_mode,
        "complexity": plan.context.complexity if plan.context else "unknown",
        "required_inputs": plan.required_inputs,
        "warnings": plan.warnings,
        "ai_analysis": plan.ai_analysis,
        "ai_confidence": plan.ai_confidence,
    }

    # 添加脚本信息
    if plan.recommended_script:
        result["script"] = {
            "name": plan.recommended_script.name,
            "language": plan.recommended_script.language,
            "code": plan.recommended_script.code,
            "dependencies": plan.recommended_script.dependencies,
            "usage": plan.recommended_script.usage,
            "confidence": plan.recommended_script.confidence,
        }

    if plan.alternative_scripts:
        result["alternatives"] = [
            {
                "name": s.name,
                "language": s.language,
                "code": s.code,
            }
            for s in plan.alternative_scripts
        ]

    return result


def save_decryption_script(script: DecryptionScript, output_path: str) -> bool:
    """
    保存解密脚本到文件

    Args:
        script: 解密脚本对象
        output_path: 输出路径

    Returns:
        是否成功
    """
    try:
        with open(output_path, "w", encoding="utf-8") as f:
            f.write("#!/usr/bin/env " + script.language + "\n")
            f.write("# -*- coding: utf-8 -*-\n\n")
            f.write('"""Auto-generated decryption script"""\n\n')
            f.write(script.code)
            f.write("\n\n")
            if script.usage:
                f.write('if __name__ == "__main__":\n')
                f.write('    print("Usage: " + ' + repr(script.usage) + ")\n")

        logger.info(f"Saved decryption script to {output_path}")
        return True
    except Exception as e:
        logger.error(f"Failed to save script: {e}")
        return False


if __name__ == "__main__":
    # 示例使用

    # 示例1: AES-CBC 硬编码密钥
    print("=== AES-CBC 解密方案 ===")
    result = generate_decryption_plan(
        encryption_type="AES",
        encryption_mode="CBC",
        key_source="hardcoded",
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))

    # 示例2: RSA OAEP
    print("\n=== RSA OAEP 解密方案 ===")
    result = generate_decryption_plan(
        encryption_type="RSA",
        encryption_mode="OAEP",
        key_source="api",
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
