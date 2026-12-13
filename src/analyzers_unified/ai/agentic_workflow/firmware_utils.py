"""
tools_firmware_analysis.py 纯函数抽离模块

Shannon entropy 计算 + CI workflow 模板生成。
"""

import math


def shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def block_entropy(data: bytes) -> float:
    """Calculate Shannon entropy for a block of bytes."""
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    length = len(data)
    entropy = 0.0
    for count in freq:
        if count > 0:
            p = count / length
            entropy -= p * math.log2(p)
    return entropy


def generate_github_actions_workflow(findings: list, arch: str) -> str:
    """Generate GitHub Actions workflow for exploit CI."""
    steps = []
    for i, f in enumerate(findings[:10]):
        title = f.get("title", f"vuln-{i}")
        steps.append(
            f"""    - name: "Test exploit: {title}"
      run: |
        python3 exploits/exploit_{i}.py --verify
      timeout-minutes: 5
      continue-on-error: true"""
        )

    return f"""name: Exploit Verification Pipeline
on:
  push:
    paths: ['exploits/**']
  workflow_dispatch:

jobs:
  exploit-verify:
    runs-on: ubuntu-latest
    container:
      image: ghcr.io/innora/sentinel-qemu:latest
    steps:
    - uses: actions/checkout@v4
    - name: Setup QEMU for {arch}
      run: |
        apt-get update && apt-get install -y qemu-system-{arch} python3-pip
        pip install pwntools keystone-engine
{chr(10).join(steps)}

    - name: Generate report
      if: always()
      run: python3 scripts/generate_exploit_report.py
"""


def generate_woodpecker_workflow(findings: list, arch: str) -> str:
    """Generate Woodpecker CI pipeline."""
    steps_yaml = ""
    for i, f in enumerate(findings[:10]):
        title = f.get("title", f"vuln-{i}")
        steps_yaml += f"""
  test-exploit-{i}:
    image: sentinel-qemu:{arch}
    commands:
      - python3 exploits/exploit_{i}.py --verify
"""
    return f"""pipeline:\n  setup:\n    image: sentinel-qemu:{arch}\n    commands:\n      - pip install pwntools keystone-engine\n{steps_yaml}"""


def generate_gitlab_workflow(findings: list, arch: str) -> str:
    """Generate GitLab CI pipeline."""
    jobs = ""
    for i, f in enumerate(findings[:10]):
        title = f.get("title", f"vuln-{i}")
        jobs += f"""
exploit-{i}:
  stage: verify
  script:
    - python3 exploits/exploit_{i}.py --verify
  allow_failure: true
"""
    return f"""stages:\n  - verify\n{jobs}"""
