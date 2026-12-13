#!/usr/bin/env python3

"""
结果展示卡片组件 v0.3.8

嵌入页可插入<inno-result-card>展示分析结果。

作者: Claude
日期: 2026-02-16
版本: 0.3.8-beta
"""

import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


logger = logging.getLogger("widget.result_card")


@dataclass
class AnalysisResult:
    """分析结果"""

    task_id: str
    label: str  # malicious, benign, suspicious
    confidence: float  # 0-100
    threat_category: Optional[str] = None
    iocs: List[Dict] = None
    metadata: Dict = None


class ResultCardComponent:
    """
    结果展示卡片组件

    支持:
    - 恶意/良性/可疑结果展示
    - 置信度可视化
    - IOC列表展示
    - 多语言
    - 主题定制
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化组件"""
        self.config = config or {}
        self._theme = self.config.get("theme", "light")
        self._lang = self.config.get("lang", "en")

    def generate_html(self, result: AnalysisResult) -> str:
        """生成HTML卡片"""
        # 颜色映射
        color_map = {
            "malicious": "#f44336",
            "benign": "#4CAF50",
            "suspicious": "#FF9800",
        }
        color = color_map.get(result.label.lower(), "#9E9E9E")

        label_text = {
            "malicious": "Malicious" if self._lang == "en" else "恶意",
            "benign": "Benign" if self._lang == "en" else "良性",
            "suspicious": "Suspicious" if self._lang == "en" else "可疑",
        }.get(result.label.lower(), result.label)

        iocs_html = ""
        if result.iocs:
            iocs_html = """
            <div class="iocs">
                <h4>IOCs</h4>
                <ul>
            """
            for ioc in result.iocs[:10]:  # 最多显示10个
                iocs_html += f"""<li>{ioc.get("type", "unknown")}: {ioc.get("value", "")}</li>"""
            iocs_html += """
                </ul>
            </div>
            """

        return f"""
<div class="inno-result-card" style="font-family: Arial, sans-serif; border: 1px solid #ddd; border-radius: 8px; padding: 20px; max-width: 400px; background: {"#fff" if self._theme == "light" else "#333"};">
    <div class="header" style="display: flex; align-items: center; margin-bottom: 15px;">
        <div class="icon" style="width: 40px; height: 40px; border-radius: 50%; background: {color}; display: flex; align-items: center; justify-content: center; color: white; font-weight: bold; margin-right: 15px;">
            {"!" if result.label.lower() == "malicious" else "✓" if result.label.lower() == "benign" else "?"}
        </div>
        <div>
            <h3 style="margin: 0; color: {color};">{label_text}</h3>
            <small style="color: #666;">Task: {result.task_id}</small>
        </div>
    </div>

    <div class="confidence" style="margin: 15px 0;">
        <label style="font-size: 12px; color: #666;">Confidence</label>
        <div style="background: #e0e0e0; border-radius: 4px; height: 8px; overflow: hidden;">
            <div style="width: {result.confidence}%; background: {color}; height: 100%;"></div>
        </div>
        <small style="color: #666;">{result.confidence:.1f}%</small>
    </div>

    {iocs_html}

    <div class="footer" style="margin-top: 15px; padding-top: 15px; border-top: 1px solid #eee; font-size: 12px; color: #999;">
        Powered by Inno-Sentinel
    </div>
</div>"""

    def generate_react_component(self) -> str:
        """生成React组件"""
        return """import React from 'react';

interface ResultCardProps {
  taskId: string;
  label: 'malicious' | 'benign' | 'suspicious';
  confidence: number;
  threatCategory?: string;
  iocs?: Array<{type: string; value: string}>;
  theme?: 'light' | 'dark';
}

const colorMap = {
  malicious: '#f44336',
  benign: '#4CAF50',
  suspicious: '#FF9800',
};

const labelMap = {
  malicious: {en: 'Malicious', zh: '恶意'},
  benign: {en: 'Benign', zh: '良性'},
  suspicious: {en: 'Suspicious', zh: '可疑'},
};

export const InnoResultCard: React.FC<ResultCardProps> = ({
  taskId,
  label,
  confidence,
  threatCategory,
  iocs = [],
  theme = 'light',
}) => {
  const color = colorMap[label];
  const labelText = labelMap[label].en;

  return (
    <div style={{
      fontFamily: 'Arial, sans-serif',
      border: '1px solid #ddd',
      borderRadius: '8px',
      padding: '20px',
      maxWidth: '400px',
      background: theme === 'light' ? '#fff' : '#333',
    }}>
      <div style={{display: 'flex', alignItems: 'center', marginBottom: '15px'}}>
        <div style={{
          width: '40px',
          height: '40px',
          borderRadius: '50%',
          background: color,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          color: 'white',
          fontWeight: 'bold',
          marginRight: '15px',
        }}>
          {label === 'malicious' ? '!' : label === 'benign' ? '✓' : '?'}
        </div>
        <div>
          <h3 style={{margin: 0, color}}>{labelText}</h3>
          <small style={{color: '#666'}}>Task: {taskId}</small>
        </div>
      </div>

      <div style={{margin: '15px 0'}}>
        <label style={{fontSize: '12px', color: '#666'}}>Confidence</label>
        <div style={{background: '#e0e0e0', borderRadius: '4px', height: '8px', overflow: 'hidden'}}>
          <div style={{width: `${confidence}%`, background: color, height: '100%'}} />
        </div>
        <small style={{color: '#666'}}>{confidence.toFixed(1)}%</small>
      </div>

      {iocs.length > 0 && (
        <div className="iocs">
          <h4>IOCs</h4>
          <ul style={{fontSize: '12px'}}>
            {iocs.slice(0, 10).map((ioc, idx) => (
              <li key={idx}>{ioc.type}: {ioc.value}</li>
            ))}
          </ul>
        </div>
      )}

      <div style={{marginTop: '15px', paddingTop: '15px', borderTop: '1px solid #eee', fontSize: '12px', color: '#999'}}>
        Powered by Inno-Sentinel
      </div>
    </div>
  );
};

export default InnoResultCard;
"""


# 便捷函数
def create_result_card(config: Optional[Dict] = None) -> ResultCardComponent:
    """创建结果卡片组件"""
    return ResultCardComponent(config)


def generate_result_card(result: AnalysisResult, config: Optional[Dict] = None) -> str:
    """生成结果卡片HTML"""
    component = ResultCardComponent(config)
    return component.generate_html(result)
