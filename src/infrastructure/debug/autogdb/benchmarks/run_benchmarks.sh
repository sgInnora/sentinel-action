#!/bin/bash
# Script to run benchmarks and generate performance reports

set -e

echo "========================================"
echo "AutoGDB 性能基准测试"
echo "========================================"

# 检查 Python 3
if ! command -v python3 &> /dev/null
then
    echo "错误: 需要 Python 3 但未找到"
    exit 1
fi

# 获取脚本所在目录
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"
cd "$SCRIPT_DIR"

# 运行异步资源管理器基准测试
echo ""
echo "========================================"
echo "运行 AsyncResourceManager 基准测试"
echo "========================================"
echo ""

# 设置并发分析数量
CONCURRENT=${1:-5}
# 设置运行次数
RUNS=${2:-3}

echo "参数:"
echo "- 并发分析数量: $CONCURRENT"
echo "- 运行次数: $RUNS"
echo ""

python3 benchmark_async_resource_manager.py --concurrent $CONCURRENT --runs $RUNS

# 检查结果文件是否存在
if [ -f benchmark_results.json ]; then
    echo ""
    echo "生成性能报告..."

    # 使用Python生成报告
    python3 -c "
import json
import os
from datetime import datetime

# 加载基准测试结果
with open('benchmark_results.json', 'r') as f:
    results = json.load(f)

# 提取摘要数据
summary = results.get('summary', {})
if not summary:
    print('警告: 基准测试结果中没有摘要数据')
    exit(1)

# 创建报告目录
report_dir = 'reports'
os.makedirs(report_dir, exist_ok=True)

# 生成报告文件名
timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
report_file = os.path.join(report_dir, f'performance_report_{timestamp}.md')

# 获取基准测试数据
concurrent = summary.get('concurrent', 'N/A')
runs = summary.get('runs', 'N/A')
date = summary.get('benchmark_date', datetime.now().isoformat())

# 格式化为人类可读的日期
try:
    date_obj = datetime.fromisoformat(date)
    formatted_date = date_obj.strftime('%Y-%m-%d %H:%M:%S')
except:
    formatted_date = date

# 获取性能指标
with_rm = summary.get('with_async_rm', {})
without_rm = summary.get('without_async_rm', {})
improvements = summary.get('improvements', {})

# 生成报告内容
report = f'''# AsyncResourceManager 性能测试报告

## 测试信息

- **日期**: {formatted_date}
- **并发分析数量**: {concurrent}
- **运行次数**: {runs}

## 性能摘要

### 总运行时间

| 配置 | 平均时间 (秒) | 改进 |
|------|--------------|-----|
| 有 AsyncRM | {with_rm.get('avg_total_time', 'N/A'):.2f} | - |
| 无 AsyncRM | {without_rm.get('avg_total_time', 'N/A'):.2f} | - |
| **改进百分比** | - | **{improvements.get('total_time', 'N/A'):.1f}%** |

### 平均分析时间

| 配置 | 平均时间 (秒) | 改进 |
|------|--------------|-----|
| 有 AsyncRM | {with_rm.get('avg_analysis_time', 'N/A'):.2f} | - |
| 无 AsyncRM | {without_rm.get('avg_analysis_time', 'N/A'):.2f} | - |
| **改进百分比** | - | **{improvements.get('analysis_time', 'N/A'):.1f}%** |

### 成功率

| 配置 | 成功率 (%) | 改进 |
|------|-----------|-----|
| 有 AsyncRM | {with_rm.get('success_rate', 'N/A') * 100:.1f} | - |
| 无 AsyncRM | {without_rm.get('success_rate', 'N/A') * 100:.1f} | - |
| **改进百分比** | - | **{improvements.get('success_rate', 'N/A'):.1f}%** |

## 结论

AsyncResourceManager 集成为 AutoGDBEngine 带来了显著的性能改进:

1. **总运行时间减少了 {improvements.get('total_time', 'N/A'):.1f}%**，表明在并发环境下更高效。
2. **平均分析时间减少了 {improvements.get('analysis_time', 'N/A'):.1f}%**，单个分析任务执行更快。
3. **成功率提高了 {improvements.get('success_rate', 'N/A'):.1f}%**，系统稳定性显著提升。

这些改进主要归因于 AsyncResourceManager 提供的资源锁定、优先级队列和冲突解决机制，使得
在并发分析场景下资源利用更有效，避免了资源冲突和死锁。
'''

# 写入报告
with open(report_file, 'w') as f:
    f.write(report)

print(f'性能报告已生成: {report_file}')
"

    echo ""
    echo "基准测试完成!"
    echo "========================================"
else
    echo "警告: 未找到基准测试结果文件 benchmark_results.json"
fi
