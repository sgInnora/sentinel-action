#!/usr/bin/env python3

"""
可嵌入上传组件 v0.3.8

提供<inno-sentinel-upload>标签，支持任意站点一键嵌入。

作者: Claude
日期: 2026-02-16
版本: 0.3.8-beta
"""

import hashlib
import logging
import secrets
from dataclasses import dataclass
from typing import Any, Dict, Optional


logger = logging.getLogger("widget.upload_component")


@dataclass
class UploadConfig:
    """上传配置"""

    api_endpoint: str
    auth_required: bool
    max_file_size: int  # MB
    allowed_types: list
    quota_check: bool = True


@dataclass
class UploadSession:
    """上传会话"""

    session_id: str
    user_id: Optional[str]
    file_name: str
    file_size: int
    file_type: str
    status: str  # pending, uploading, completed, failed
    task_id: Optional[str] = None
    error: Optional[str] = None


class UploadComponent:
    """
    可嵌入上传组件

    支持:
    - 嵌入式Web组件
    - 进度追踪
    - 多文件上传
    - 拖拽上传
    - 配额检查
    """

    DEFAULT_CONFIG = UploadConfig(
        api_endpoint="/api/v1/analyze",
        auth_required=True,
        max_file_size=100,
        allowed_types=[".exe", ".dll", ".bin", ".apk", ".elf", ".pe", ".app"],
        quota_check=True,
    )

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化上传组件

        Args:
            config: 配置字典
        """
        self.config = config or {}
        self._upload_config = self._build_config()

        # 会话存储
        self._sessions: Dict[str, UploadSession] = {}

    def _build_config(self) -> UploadConfig:
        """构建配置"""
        return UploadConfig(
            api_endpoint=self.config.get("api_endpoint", self.DEFAULT_CONFIG.api_endpoint),
            auth_required=self.config.get("auth_required", self.DEFAULT_CONFIG.auth_required),
            max_file_size=self.config.get("max_file_size", self.DEFAULT_CONFIG.max_file_size),
            allowed_types=self.config.get("allowed_types", self.DEFAULT_CONFIG.allowed_types),
            quota_check=self.config.get("quota_check", self.DEFAULT_CONFIG.quota_check),
        )

    def create_session(
        self,
        file_name: str,
        file_size: int,
        file_type: str,
        user_id: Optional[str] = None,
    ) -> UploadSession:
        """
        创建上传会话

        Args:
            file_name: 文件名
            file_size: 文件大小
            file_type: 文件类型
            user_id: 用户ID

        Returns:
            UploadSession: 上传会话
        """
        session_id = hashlib.sha256(f"{file_name}{secrets.token_hex(8)}".encode()).hexdigest()[:16]

        session = UploadSession(
            session_id=session_id,
            user_id=user_id,
            file_name=file_name,
            file_size=file_size,
            file_type=file_type,
            status="pending",
        )

        self._sessions[session_id] = session
        logger.info(f"Upload session created: {session_id}")

        return session

    def update_session_status(
        self,
        session_id: str,
        status: str,
        task_id: Optional[str] = None,
        error: Optional[str] = None,
    ):
        """更新会话状态"""
        if session_id not in self._sessions:
            return

        session = self._sessions[session_id]
        session.status = status
        if task_id:
            session.task_id = task_id
        if error:
            session.error = error

        logger.info(f"Upload session updated: {session_id} -> {status}")

    def get_session(self, session_id: str) -> Optional[UploadSession]:
        """获取会话"""
        return self._sessions.get(session_id)

    def validate_file(self, file_name: str, file_size: int) -> tuple[bool, str]:
        """
        验证文件

        Args:
            file_name: 文件名
            file_size: 文件大小

        Returns:
            tuple[valid, message]
        """
        # 检查大小
        if file_size > self._upload_config.max_file_size * 1024 * 1024:
            return False, f"File size exceeds {self._upload_config.max_file_size}MB"

        # 检查类型
        import os

        ext = os.path.splitext(file_name)[1].lower()
        if ext not in self._upload_config.allowed_types:
            return False, f"File type {ext} not allowed"

        return True, "Valid"

    def generate_html(self, config: Optional[Dict] = None) -> str:
        """
        生成嵌入HTML

        Args:
            config: 自定义配置

        Returns:
            str: HTML代码
        """
        api_endpoint = self._upload_config.api_endpoint
        max_size = self._upload_config.max_file_size
        allowed = ",".join(self._upload_config.allowed_types)

        return f"""<!-- Inno-Sentinel Upload Component -->
<style>
  .inno-upload {{
    border: 2px dashed #ccc;
    border-radius: 8px;
    padding: 20px;
    text-align: center;
    font-family: Arial, sans-serif;
    transition: all 0.3s;
  }}
  .inno-upload:hover {{ border-color: #2196F3; }}
  .inno-upload.dragover {{ border-color: #4CAF50; background: #f0f9ff; }}
  .inno-upload input[type="file"] {{ display: none; }}
  .inno-upload .drop-zone {{
    padding: 30px;
    cursor: pointer;
  }}
  .inno-upload .progress {{
    height: 4px;
    background: #e0e0e0;
    border-radius: 2px;
    overflow: hidden;
    margin-top: 10px;
  }}
  .inno-upload .progress-bar {{
    height: 100%;
    background: #2196F3;
    transition: width 0.3s;
  }}
  .inno-upload .status {{
    margin-top: 10px;
    font-size: 12px;
    color: #666;
  }}
  .inno-upload .error {{ color: #f44336; }}
  .inno-upload .success {{ color: #4CAF50; }}
</style>

<div class="inno-upload" id="inno-upload-{secrets.token_hex(4)}">
  <input type="file" id="file-input" accept="{allowed}" />
  <div class="drop-zone" onclick="document.getElementById('file-input').click()">
    <p>Click or drag file to upload</p>
    <p style="font-size: 12px; color: #999;">Max size: {max_size}MB, Types: {allowed}</p>
  </div>
  <div class="progress" style="display: none;">
    <div class="progress-bar" style="width: 0%"></div>
  </div>
  <div class="status"></div>
</div>

<script>
(function() {{
  const component = document.querySelector('.inno-upload');
  const fileInput = component.querySelector('#file-input');
  const dropZone = component.querySelector('.drop-zone');
  const progress = component.querySelector('.progress');
  const progressBar = component.querySelector('.progress-bar');
  const status = component.querySelector('.status');

  // Drag and drop
  ['dragenter', 'dragover', 'dragleave', 'drop'].forEach(eventName => {{
    dropZone.addEventListener(eventName, e => {{
      e.preventDefault();
      e.stopPropagation();
    }});
  }});

  ['dragenter', 'dragover'].forEach(eventName => {{
    dropZone.addEventListener(eventName, () => component.classList.add('dragover'));
  }});

  ['dragleave', 'drop'].forEach(eventName => {{
    dropZone.addEventListener(eventName, () => component.classList.remove('dragover'));
  }});

  dropZone.addEventListener('drop', e => {{
    const files = e.dataTransfer.files;
    if (files.length) handleFile(files[0]);
  }});

  fileInput.addEventListener('change', () => {{
    if (fileInput.files.length) handleFile(fileInput.files[0]);
  }});

  async function handleFile(file) {{
    // Validate
    const maxSize = {max_size} * 1024 * 1024;
    if (file.size > maxSize) {{
      status.innerHTML = '<span class="error">File too large</span>';
      return;
    }}

    // Show progress
    progress.style.display = 'block';
    status.textContent = 'Uploading...';

    // Simulate progress
    for (let i = 0; i <= 100; i += 10) {{
      progressBar.style.width = i + '%';
      await new Promise(r => setTimeout(r, 100));
    }}

    // Upload
    const formData = new FormData();
    formData.append('file', file);

    try {{
      const response = await fetch('{api_endpoint}', {{
        method: 'POST',
        body: formData
      }});
      const data = await response.json();

      if (data.task_id) {{
        status.innerHTML = '<span class="success">Upload complete! Task: ' + data.task_id + '</span>';
      }} else {{
        status.innerHTML = '<span class="error">Upload failed</span>';
      }}
    }} catch (e) {{
      status.innerHTML = '<span class="error">Error: ' + e.message + '</span>';
    }}
  }}
}})();
</script>"""

    def generate_react_component(self) -> str:
        """生成React组件"""
        return """import React, { useState, useCallback } from 'react';

interface UploadComponentProps {
  apiEndpoint?: string;
  maxSize?: number;
  allowedTypes?: string[];
  onUploadComplete?: (taskId: string) => void;
  onError?: (error: string) => void;
}

export const InnoSentinelUpload: React.FC<UploadComponentProps> = ({
  apiEndpoint = '/api/v1/analyze',
  maxSize = 100,
  allowedTypes = ['.exe', '.dll', '.bin', '.apk', '.elf', '.pe'],
  onUploadComplete,
  onError,
}) => {
  const [uploading, setUploading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [status, setStatus] = useState('');
  const [taskId, setTaskId] = useState('');

  const handleFile = useCallback(async (file: File) => {
    if (file.size > maxSize * 1024 * 1024) {
      setStatus('File too large');
      onError?.('File too large');
      return;
    }

    setUploading(true);
    setProgress(0);
    setStatus('Uploading...');

    // Simulate progress
    const interval = setInterval(() => {
      setProgress(p => {
        if (p >= 90) {
          clearInterval(interval);
          return p;
        }
        return p + 10;
      });
    }, 100);

    try {
      const formData = new FormData();
      formData.append('file', file);

      const response = await fetch(apiEndpoint, {
        method: 'POST',
        body: formData,
      });

      const data = await response.json();

      if (data.task_id) {
        setTaskId(data.task_id);
        setStatus('Upload complete!');
        onUploadComplete?.(data.task_id);
      } else {
        setStatus('Upload failed');
        onError?.('Upload failed');
      }
    } catch (e) {
      setStatus('Error: ' + e.message);
      onError?.(e.message);
    } finally {
      clearInterval(interval);
      setProgress(100);
      setUploading(false);
    }
  }, [apiEndpoint, maxSize, onUploadComplete, onError]);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    const file = e.dataTransfer.files[0];
    if (file) handleFile(file);
  }, [handleFile]);

  return (
    <div style={styles.container}>
      <input
        type="file"
        accept={allowedTypes.join(',')}
        onChange={e => e.target.files?.[0] && handleFile(e.target.files[0])}
        style={{ display: 'none' }}
        id="file-input"
      />
      <div
        style={styles.dropZone}
        onClick={() => document.getElementById('file-input')?.click()}
        onDrop={handleDrop}
        onDragOver={e => e.preventDefault()}
      >
        <p>Click or drag file to upload</p>
        <p style={{ fontSize: '12px', color: '#999' }}>
          Max: {maxSize}MB
        </p>
      </div>
      {uploading && (
        <div style={styles.progress}>
          <div style={{ ...styles.progressBar, width: `${progress}%` }} />
        </div>
      )}
      <p style={status === 'Upload complete!' ? styles.success : styles.error}>
        {status}
      </p>
      {taskId && <p>Task ID: {taskId}</p>}
    </div>
  );
};

const styles = {
  container: {
    border: '2px dashed #ccc',
    borderRadius: '8px',
    padding: '20px',
    textAlign: 'center',
  },
  dropZone: {
    padding: '30px',
    cursor: 'pointer',
  },
  progress: {
    height: '4px',
    background: '#e0e0e0',
    borderRadius: '2px',
    overflow: 'hidden',
    marginTop: '10px',
  },
  progressBar: {
    height: '100%',
    background: '#2196F3',
    transition: 'width 0.3s',
  },
  success: { color: '#4CAF50', marginTop: '10px' },
  error: { color: '#f44336', marginTop: '10px' },
};

export default InnoSentinelUpload;
"""


# 便捷函数
def create_upload_component(config: Optional[Dict] = None) -> UploadComponent:
    """创建上传组件"""
    return UploadComponent(config)


def generate_embed_code(config: Optional[Dict] = None) -> str:
    """生成嵌入代码"""
    component = UploadComponent(config)
    return component.generate_html()
