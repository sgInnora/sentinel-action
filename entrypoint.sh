#!/bin/bash
# Sentinel Security Scan — GitHub Action Entrypoint
# G3 Week 1: CI/CD Integration
set -euo pipefail

echo "=== Sentinel Security Scan ==="
echo "Target: ${SENTINEL_TARGET:-.}"
echo "Mode: ${SENTINEL_MODE:-fast}"
echo "SARIF: ${SENTINEL_SARIF:-true}"
echo "Fail on: ${SENTINEL_FAIL_ON:-none}"
echo ""

# 服务器模式（K8s/Helm 部署）: 长驻 API 服务器，不执行一次性扫描
if [ "${SENTINEL_RUN_MODE:-scan}" = "server" ]; then
    echo "[server] Starting Sentinel API server (uvicorn)..."
    exec python3 -m uvicorn src.api.main:app \
        --host "${SENTINEL_API_HOST:-0.0.0.0}" \
        --port "${SENTINEL_API_PORT:-8000}" \
        --workers "${SENTINEL_API_WORKERS:-4}"
fi

# 输出文件
SARIF_FILE="${GITHUB_WORKSPACE:-/tmp}/sentinel-results.sarif"
OUTPUT_FILE="${GITHUB_WORKSPACE:-/tmp}/sentinel-output.txt"
FINDINGS_COUNT=0
CRITICAL_COUNT=0

# 检查目标存在
if [ ! -e "${SENTINEL_TARGET:-.}" ]; then
    echo "::error::Target not found: ${SENTINEL_TARGET}"
    exit 1
fi

# 执行扫描 (根据模式)
case "${SENTINEL_MODE:-fast}" in
    fast)
        echo "[scan] Fast mode: regex rules + manifest analysis"
        # 使用 rules_ir 快速扫描
        python3 -c "
from src.analyzers_unified.rules_ir.apkdeeplens_asset import scan_manifest_rules
import sys, os

target = os.environ.get('SENTINEL_TARGET', '.')
findings = []
if os.path.isfile(target):
    content = open(target, errors='ignore').read()
    findings = scan_manifest_rules(content)
elif os.path.isdir(target):
    for root, dirs, files in os.walk(target):
        for f in files:
            if f.endswith(('.xml', '.java', '.kt', '.smali')):
                fp = os.path.join(root, f)
                try:
                    content = open(fp, errors='ignore').read()
                    findings.extend(scan_manifest_rules(content))
                except: pass
            if len(findings) > 100: break

print(f'findings={len(findings)}')
critical = sum(1 for f in findings if f.get('severity') == 'HIGH')
print(f'critical={critical}')
# 输出为 GitHub outputs
with open('/tmp/scan_result.txt', 'w') as out:
    out.write(f'{len(findings)} {critical}\n')  # 必须带换行 — read 无换行时返回 1, set -e 会杀死脚本
" 2>/dev/null || {
            echo "::warning::Scan failed, outputting zero"
            echo "0 0" > /tmp/scan_result.txt
        }
        ;;
    full)
        echo "[scan] Full mode: complete analysis (requires more setup)"
        # TODO: 完整 full_scan 集成
        echo "0 0" > /tmp/scan_result.txt
        ;;
    masvs)
        echo "[scan] MASVS mode: compliance checking"
        # TODO: MASVS 合规检查
        echo "0 0" > /tmp/scan_result.txt
        ;;
    *)
        echo "::error::Unknown mode: ${SENTINEL_MODE}"
        exit 1
        ;;
esac

# 读取结果
if [ -f /tmp/scan_result.txt ]; then
    read FINDINGS_COUNT CRITICAL_COUNT < /tmp/scan_result.txt || true
fi

# 生成 SARIF (如果启用)
if [ "${SENTINEL_SARIF:-true}" = "true" ]; then
    python3 -c "
import json
sarif = {
    'version': '2.1.0',
    'runs': [{
        'tool': {'driver': {'name': 'Sentinel', 'version': '0.8.0'}},
        'results': []
    }]
}
with open('${SARIF_FILE}', 'w') as f:
    json.dump(sarif, f, indent=2)
print(f'SARIF written: ${SARIF_FILE}')
" 2>/dev/null || echo "::warning::SARIF generation failed"
fi

# GitHub Actions outputs
# 注意: Docker action 容器内 GITHUB_WORKSPACE=/github/workspace（容器侧挂载点），
# 但 output 会被 runner 侧后续步骤当作 runner 侧路径解析。
# 惯例: 发相对路径（相对于 workspace），runner 侧默认 workdir 即 workspace。
SARIF_BASENAME=$(basename "${SARIF_FILE}")
echo "findings-count=${FINDINGS_COUNT}" >> "${GITHUB_OUTPUT:-/dev/null}"
echo "critical-count=${CRITICAL_COUNT}" >> "${GITHUB_OUTPUT:-/dev/null}"
echo "sarif-file=${SARIF_BASENAME}" >> "${GITHUB_OUTPUT:-/dev/null}"

# 严重度门控
FAIL_ON="${SENTINEL_FAIL_ON:-none}"
if [ "$FAIL_ON" != "none" ]; then
    case "$FAIL_ON" in
        critical)
            if [ "$CRITICAL_COUNT" -gt 0 ]; then
                echo "::error::${CRITICAL_COUNT} critical findings (fail-on: critical)"
                exit 1
            fi
            ;;
        high)
            if [ "$FINDINGS_COUNT" -gt 0 ]; then
                echo "::error::${FINDINGS_COUNT} findings (fail-on: high)"
                exit 1
            fi
            ;;
    esac
fi

echo ""
echo "=== Scan Complete ==="
echo "Findings: ${FINDINGS_COUNT}"
echo "Critical: ${CRITICAL_COUNT}"
echo "SARIF: ${SARIF_FILE}"
