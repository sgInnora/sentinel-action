# reverse_playbook

把「加固 App 逆向」这件事从个人经验变成可执行、可验收的流程。三个子层：

| 层 | 解决什么 | 核心 API |
|---|---|---|
| `playbook.py` | 到哪一步了、能不能说完成 | `Playbook` / `PhaseStatus` / `Evidence` |
| `hardening.py` | 加固做了哪些、还缺哪些 | `HARDENING_RULES` / `audit_hardening` |
| `sdk_baseline.py` | 第三方 `.so` 哪些是死代码、怎么替换 | `SdkBaseline` / `judge_liveness` / `replace_plan` |

## 为什么需要它

逆向报告最常见的失效方式是「看起来全做完了」：阶段清单打满勾，但没人能回答
「这条结论用什么命令复现」「没被调用的库凭什么判死」「写了检测代码是不是等于检测生效」。
本模块的每条判定都强制绑定证据或反例，缺了就不放行。

## 用法

```python
from src.analyzers_unified.reverse_playbook import (
    Playbook, PhaseStatus, Evidence, audit_hardening,
    parse_baseline_tsv, apply_liveness, replace_plan,
)

pb = Playbook(target="com.example.app")
pb.mark("triage", PhaseStatus.VERIFIED)
pb.add_evidence("triage", Evidence(location="so:0xe379c", command="objdump -d", artifact="md5:ef3f614b…"))
print(pb.render())
print(pb.can_claim_complete())   # 证据不全 → False
print(pb.next_actions())
```

```bash
python -m src.analyzers_unified.reverse_playbook catalog              # 六阶段与判据
python -m src.analyzers_unified.reverse_playbook rules --json         # S1–S11 规则表
python -m src.analyzers_unified.reverse_playbook audit path/to/project
python -m src.analyzers_unified.reverse_playbook baseline base.tsv --evidence ev.json
python -m src.analyzers_unified.reverse_playbook plan base.tsv ev.json
python -m src.analyzers_unified.reverse_playbook new com.target.app   # 生成空账本
```

退出码：`0` 正常；`1` 覆盖率为 0（或全部未落地）；`2` 路径不存在/输入非法。

## 三个刻意的设计选择

**1. 规则即数据，不是 if 分支。**
`HARDENING_RULES` 是 `HardeningRule` 的列表，含 `code/title/goal/detect/patterns/evidence_required/pitfall`。
同一份知识要同时喂给 Python 调用方、CLI 和 prompt 注入；写成硬编码检查函数就只能服务一处。
每条规则必须带 `evidence_required`（证明它生效需要什么）和 `pitfall`（最常见的误判），
这是对抗「写了代码=加固生效」的唯一可执行约束。

**2. 文档不算实现。**
`DEFAULT_TEXT_EXT` 显式排除 `.md/.txt/.rst`（名单在 `AUDIT_DOC_EXT`）。
第一版把 README 一起扫，结果在一个只写了文档的工程上报出 100% 覆盖——检测串出现在文档里
恰恰说明它**没**被实现。这个假阳性是本模块诞生时踩的第一个坑。

**3. 死代码要三实验齐否。**
`judge_liveness` 只在「静态引用 0 + 登记表空 + dlopen 全程未见」同时成立时给 `DEAD`；
只否一两项给 `CONDITIONAL`（明确要求补齐），缺动态实验时最多 `CONDITIONAL`。
因为「这次启动路径没加载」和「永远不会加载」是两件事——实测中同一个 SDK 在首页从不加载、
进对局才加载，只做一次观测就会误判。

## 测试

```bash
python -m pytest tests/unit/test_reverse_playbook.py -q   # 20 passed
```

覆盖：六阶段顺序与「无证据不可宣称完成」、证据三字段、S1–S11 完备性、代码命中/文档忽略/build 目录跳过、
基线 TSV 解析、三实验判定矩阵、加壳判据（SONAME 不符 / `.text < 4096`）、导出口径混用告警、CLI 四子命令与退出码。

## 已知边界

- 规则命中是**文本模式匹配**，不做语义分析：把检测逻辑拆成字符串拼接（`"frida"+"-server"`）会漏。
  这是刻意的取舍——语义分析成本高，而漏报会由人工复核兜住，误报会让整张表不可信。
- 基线表只吃 TSV/`fnobj|nm_lines|nm_split` 三口径，不直接读 ELF；采集交给外部脚本（见 `skills/sdk-supplychain-inventory`）。
- `replace_plan` 给的是分档建议（可直接移除 / 需评估 / 保留），不生成替换代码。
