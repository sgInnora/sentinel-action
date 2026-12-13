"""flywheel.synthetic_sample_factory — 合成样本工厂（TOP30 方案 20，P1）。

设计（RSI-Anything 落地）：
- 程序生成器批量产出带已知 ground truth 漏洞的合成样本
- 可控 CWE 类型 / 难度分级
- 用途: 评测（检测管线质量）/ 训练数据增强 / world model 试错

⚠️ 反驳修正（TOP30 方案 20 风险条款）：
- 合成分布偏离真实 → 定期用真实样本校验迁移效果
- 本模块生成的样本仅用于飞轮内部（评测/训练）, 不替代真实样本

与现有层的关系：
- build_heldout_v9.py（scripts/loop/）: heldout 样本构建（现有基础层）
- synthetic_sample_factory.py（本模块）: 合成样本生成层（可编程 API）
"""

from __future__ import annotations

import hashlib
import random
from dataclasses import asdict, dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# Ground truth 模板库（CWE 类型 × 难度分级）
# ---------------------------------------------------------------------------

# 每个模板: cwe_type → [(难度, 内容模板, 期望 findings)]
# 内容模板用 {placeholder} 占位符, 生成时随机填充
GROUND_TRUTH_TEMPLATES: dict[str, list[dict[str, Any]]] = {
    "CWE-798": [  # 硬编码凭据
        {
            "difficulty": "easy",
            "content_template": (
                "# config file\n"
                "database.host = {db_host}\n"
                'database.password = "{password}"\n'
                'api.key = "{api_key}"\n'
            ),
            "expected_findings": [
                {
                    "cwe_id": "CWE-798",
                    "title": "hardcoded database password",
                    "severity": "high",
                    "evidence_hint": "database.password",
                },
                {
                    "cwe_id": "CWE-798",
                    "title": "hardcoded api key",
                    "severity": "high",
                    "evidence_hint": "api.key",
                },
            ],
        },
        {
            "difficulty": "medium",
            "content_template": (
                "public class DbConfig {\n"
                '    private static final String DB_PASS = "{password}";\n'
                '    private static final String SECRET = "{secret}";\n'
                "    // TODO: move to env vars\n"
                "}\n"
            ),
            "expected_findings": [
                {
                    "cwe_id": "CWE-798",
                    "title": "hardcoded DB_PASS constant",
                    "severity": "high",
                    "evidence_hint": "DB_PASS",
                },
                {
                    "cwe_id": "CWE-798",
                    "title": "hardcoded SECRET constant",
                    "severity": "high",
                    "evidence_hint": "SECRET",
                },
            ],
        },
    ],
    "CWE-312": [  # 明文存储敏感信息
        {
            "difficulty": "easy",
            "content_template": (
                "# user storage\n"
                "user.alice.password_hash = plain:{password}\n"
                "user.alice.ssn = {ssn}\n"
            ),
            "expected_findings": [
                {
                    "cwe_id": "CWE-312",
                    "title": "cleartext password storage",
                    "severity": "high",
                    "evidence_hint": "password_hash = plain:",
                },
                {
                    "cwe_id": "CWE-312",
                    "title": "cleartext SSN storage",
                    "severity": "critical",
                    "evidence_hint": "ssn",
                },
            ],
        },
    ],
    "CWE-89": [  # SQL 注入
        {
            "difficulty": "easy",
            "content_template": (
                "def get_user(user_id):\n"
                '    query = "SELECT * FROM users WHERE id = " + user_id\n'
                "    return db.execute(query)\n"
            ),
            "expected_findings": [
                {
                    "cwe_id": "CWE-89",
                    "title": "SQL injection via string concatenation",
                    "severity": "critical",
                    "evidence_hint": 'query = "SELECT',
                },
            ],
        },
        {
            "difficulty": "medium",
            "content_template": (
                "app.get('/search')\n"
                "def search():\n"
                "    keyword = request.args.get('q', '')\n"
                "    sql = f\"SELECT * FROM products WHERE name LIKE '%{keyword}%'\"\n"
                "    return db.query(sql)\n"
            ),
            "expected_findings": [
                {
                    "cwe_id": "CWE-89",
                    "title": "SQL injection via f-string",
                    "severity": "critical",
                    "evidence_hint": 'f"SELECT',
                },
            ],
        },
    ],
    "CWE-22": [  # 路径遍历
        {
            "difficulty": "easy",
            "content_template": (
                "def read_file(filename):\n"
                '    path = "/data/" + filename\n'
                "    return open(path).read()\n"
            ),
            "expected_findings": [
                {
                    "cwe_id": "CWE-22",
                    "title": "path traversal via unsanitized filename",
                    "severity": "high",
                    "evidence_hint": 'path = "/data/" + filename',
                },
            ],
        },
    ],
    "CWE-79": [  # XSS
        {
            "difficulty": "easy",
            "content_template": (
                '<div id="output">\n  <script>document.write(userInput);</script>\n</div>\n'
            ),
            "expected_findings": [
                {
                    "cwe_id": "CWE-79",
                    "title": "XSS via document.write",
                    "severity": "medium",
                    "evidence_hint": "document.write(userInput)",
                },
            ],
        },
    ],
}

# 占位符填充值池（随机选择）
_PLACEHOLDER_VALUES = {
    "db_host": ["localhost", "db.internal", "10.0.0.5"],
    "password": ["hunter2", "P@ssw0rd123", "s3cr3t!", "admin2024"],
    "api_key": ["sk-abc123def456", "AKIAIOSFODNN7EXAMPLE", "ghp_abc123def456ghi789"],
    "secret": ["mysecretkey123", "topsecret456"],
    "ssn": ["123-45-6789", "987-65-4321"],
    "keyword": ["test", "search", "admin", "user"],
}


@dataclass
class SyntheticSample:
    """合成样本（带已知 ground truth）。"""

    sample_id: str
    cwe_type: str
    difficulty: str
    content: str
    ground_truth_findings: list[dict] = field(default_factory=list)
    content_hash: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _fill_placeholders(template: str, rng: random.Random) -> str:
    """填充模板占位符（随机值）。"""
    import re

    def repl(m: Any) -> Any:
        key = m.group(1)
        values = _PLACEHOLDER_VALUES.get(key, ["value"])
        return rng.choice(values)

    return re.sub(r"\{(\w+)\}", repl, template)


def generate_synthetic_sample(
    cwe_type: str, difficulty: str = "easy", seed: int | None = None
) -> SyntheticSample:
    """生成单个合成样本（带已知 ground truth）。

    Args:
        cwe_type: CWE 类型（GROUND_TRUTH_TEMPLATES 的 key）
        difficulty: 难度分级（easy/medium/hard）
        seed: 随机种子（None = 随机; 指定 = 确定性生成）

    Returns:
        SyntheticSample

    Raises:
        ValueError: 不支持的 CWE 类型或难度
    """
    templates = GROUND_TRUTH_TEMPLATES.get(cwe_type)
    if not templates:
        raise ValueError(
            f"unsupported cwe_type: {cwe_type} (supported: {sorted(GROUND_TRUTH_TEMPLATES.keys())})"
        )

    # 按难度筛选模板（无匹配难度的模板 → 用第一个）
    matched = [t for t in templates if t["difficulty"] == difficulty]
    template = matched[0] if matched else templates[0]

    rng = random.Random(seed)
    content = _fill_placeholders(template["content_template"], rng)
    content_hash = hashlib.sha256(content.encode()).hexdigest()[:16]

    # sample_id 保证唯一性: cwe + difficulty + content_hash + 序号 nonce
    # （同 cwe+difficulty 下占位符值池小, content_hash 可能碰撞 →
    # 加序号 nonce 消歧）
    _id_counter = getattr(generate_synthetic_sample, "_counter", 0) + 1
    generate_synthetic_sample._counter = _id_counter
    sample_id = f"syn-{cwe_type.lower()}-{difficulty}-{content_hash[:8]}-{_id_counter:06d}"

    return SyntheticSample(
        sample_id=sample_id,
        cwe_type=cwe_type,
        difficulty=template["difficulty"],
        content=content,
        ground_truth_findings=list(template["expected_findings"]),
        content_hash=content_hash,
    )


def generate_batch(
    cwe_types: list[str] | None = None,
    difficulty: str = "easy",
    count: int = 10,
    seed: int | None = None,
) -> list[SyntheticSample]:
    """批量生成合成样本。

    Args:
        cwe_types: CWE 类型列表（None = 全部支持类型轮转）
        difficulty: 难度分级
        count: 生成数量
        seed: 随机种子

    Returns:
        合成样本列表
    """
    if cwe_types is None:
        cwe_types = sorted(GROUND_TRUTH_TEMPLATES.keys())

    samples = []
    rng = random.Random(seed)
    for i in range(count):
        cwe = cwe_types[i % len(cwe_types)]
        sample_seed = rng.randint(0, 2**31 - 1) if seed is None else seed + i
        samples.append(generate_synthetic_sample(cwe, difficulty, seed=sample_seed))
    return samples


def evaluate_detection(findings: list[dict], sample: SyntheticSample) -> dict:
    """评测检测管线对合成样本的检测质量。

    匹配逻辑: 期望 finding 的 cwe_id + evidence_hint 出现在
    实际 findings 的任何文本字段里 → 命中。

    Returns:
        评测结果 dict: detected / missed / precision / recall / f1
    """
    gt = sample.ground_truth_findings
    findings_text = " ".join(
        str(v) for f in findings for v in f.values() if isinstance(v, (str, int, float))
    )

    detected = []
    missed = []
    for expected in gt:
        cwe = expected.get("cwe_id", "")
        hint = expected.get("evidence_hint", "")
        # 匹配规则: evidence_hint 必须出现（hint 比 cwe 更待异性,
        # 只匹配 cwe 会过度检测——同 cwe 的任何 finding 都会命中）
        if hint and hint in findings_text:
            detected.append(expected)
        else:
            missed.append(expected)

    tp = len(detected)
    fn = len(missed)
    fp = max(0, len(findings) - tp)  # 实际 findings 超过命中的部分算 FP
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

    return {
        "sample_id": sample.sample_id,
        "cwe_type": sample.cwe_type,
        "difficulty": sample.difficulty,
        "ground_truth_count": len(gt),
        "detected_count": tp,
        "missed_count": fn,
        "false_positive_count": fp,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
        "detected": detected,
        "missed": missed,
    }
