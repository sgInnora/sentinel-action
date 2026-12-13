# 二进制分析框架

## 简介

二进制分析框架是一个统一的模块化系统，用于分析各种格式的二进制文件，包括PE、APK、ELF和Mach-O等。该框架采用插件化架构，支持多种分析方法和检测技术，提供一致的接口和灵活的扩展能力。

## 主要特性

- **统一分析接口**：提供单一入口点，支持多种二进制格式
- **插件化架构**：基于插件的分析功能，易于扩展和定制
- **自动格式检测**：自动识别文件类型并调用相应的分析器
- **一致的结果格式**：标准化的分析结果格式，便于整合和比较
- **多级分析能力**：从基础静态分析到高级行为分析
- **综合威胁评估**：整合多个插件的分析结果，提供全面的威胁评估

## 目录结构

```
binary_analysis/
├── __init__.py                # 模块初始化
├── unified_analyzer.py        # 统一分析入口
├── migration_plan.md          # 插件迁移计划文档
├── plugins/                   # 插件基础设施
│   ├── __init__.py            # 定义插件基类和注册机制
│   ├── base/                  # 基础插件
│   └── common/                # 通用插件
├── formats/                   # 按文件格式组织
│   ├── __init__.py
│   ├── pe/                    # PE文件相关
│   │   ├── __init__.py
│   │   ├── analyzer.py        # PE分析器
│   │   └── plugins/           # PE专用插件
│   ├── apk/                   # APK文件相关
│   │   ├── __init__.py
│   │   ├── analyzer.py        # APK分析器
│   │   └── plugins/           # APK专用插件
│   ├── elf/                   # ELF文件相关
│   └── macho/                 # Mach-O文件相关
├── common/                    # 通用分析功能
│   └── __init__.py
├── utils/                     # 工具函数
│   └── __init__.py
├── emulation/                 # 模拟执行功能
├── dynamic/                   # 动态分析功能
├── threat_detection/          # 威胁检测功能
└── visualization/             # 可视化功能
```

## 快速开始

使用统一分析接口分析二进制文件非常简单：

```python
from src.binary_analysis.unified_analyzer import analyze_binary

# 分析文件并获取结果
result = analyze_binary("path/to/binary_file")

# 输出分析结果
print(f"文件类型: {result.get('file_type')}")
print(f"检测到的威胁: {len(result.get('threats', []))} 个")

# 详细分析结果
for plugin_name, plugin_results in result.get('analysis_results', {}).items():
    print(f"\n插件 {plugin_name} 的分析结果:")
    for finding in plugin_results:
        print(f"- [{finding.get('severity', 'info').upper()}] {finding.get('description')}")
```

## 开发自定义插件

开发一个新的分析插件只需继承基类并实现分析方法：

```python
from src.binary_analysis.plugins import BinaryAnalysisPlugin

class MyCustomAnalyzer(BinaryAnalysisPlugin):
    """自定义PE文件分析插件"""

    def __init__(self):
        super().__init__()
        self.name = "MyCustomAnalyzer"
        self.description = "自定义分析插件示例"
        self.version = "1.0.0"
        self.supported_formats = [".exe", ".dll"]

    def analyze(self, file_path):
        """实现分析逻辑"""
        findings = []

        # 实现你的分析逻辑
        # ...

        # 添加发现的问题
        findings.append({
            "type": "custom_finding",
            "severity": "medium",
            "description": "发现可疑模式",
            "details": "详细描述..."
        })

        return findings
```

## 插件接口规范

所有插件必须遵循以下接口规范：

1. **初始化方法**：设置基本元数据
2. **analyze方法**：接受文件路径，返回分析结果列表
3. **标准化结果格式**：每个发现必须包含类型、严重程度、描述和详情等字段

```python
# 标准结果格式
{
    "type": "finding_type",         # 发现类型
    "severity": "critical|high|medium|low|info",  # 严重程度
    "description": "简要描述",       # 简短描述
    "details": "详细信息",          # 详细信息
    # 可选的特定于分析类型的附加字段
}
```

## 插件开发指南

详细的插件开发指南请参考[docs/PLUGIN_DEVELOPMENT_GUIDE.md](../../docs/PLUGIN_DEVELOPMENT_GUIDE.md)。

## 注意事项

- 当前正在进行插件迁移工作，请参考[migration_plan.md](migration_plan.md)了解详情
- 部分高级功能需要额外的依赖项，请确保环境配置正确
- 对于超过100MB的大型二进制文件，建议增加分析超时设置
