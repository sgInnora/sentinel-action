# Sentinel Security Scan — GitHub Action Docker Image
# G3 Week 1: CI/CD Integration
FROM python:3.12-slim AS production

LABEL org.opencontainers.image.title="Sentinel Security Scan"
LABEL org.opencontainers.image.description="AI-driven security analysis for mobile/binary files"
LABEL org.opencontainers.image.licenses="AGPL-3.0"

# 系统依赖 (二进制分析工具)
RUN apt-get update && apt-get install -y --no-install-recommends \
    default-jre-headless \
    && rm -rf /var/lib/apt/lists/*

# 工作目录
WORKDIR /sentinel

# 复制项目 (CI 构建时上下文为仓库根)
COPY . .

# 修复权限: 非 root 运行用户（K8s podSecurityContext runAsUser=1000）需要可读可写
RUN chown -R 1000:1000 /sentinel && chmod -R u+rwX /sentinel

# 安装 Python 依赖 (最小集 — Action 模式只需核心)
RUN pip install --no-cache-dir \
    fastapi uvicorn pydantic \
    structlog dynaconf \
    && pip install --no-cache-dir -e . 2>/dev/null || true

# 入口脚本
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]

# development stage（.env BUILD_TARGET=development；继承 production + 调试工具）
FROM production AS development
RUN pip install --no-cache-dir debugpy pytest ruff
