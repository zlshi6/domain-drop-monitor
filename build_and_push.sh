#!/usr/bin/env bash
set -euo pipefail

DOCKER_USER="${DOCKER_USER:-zlshi}"
IMAGE_NAME="${IMAGE_NAME:-domain-drop-monitor}"
TAG="${TAG:-latest}"
FULL_IMAGE="${DOCKER_USER}/${IMAGE_NAME}:${TAG}"

echo "=========================================="
echo "准备构建并推送全栈镜像: ${FULL_IMAGE}"
echo "=========================================="

# 安全登录：优先使用环境变量 DOCKER_TOKEN，否则交互式安全输入（不回显）
if [ -n "${DOCKER_TOKEN:-}" ]; then
  echo "${DOCKER_TOKEN}" | docker login -u "${DOCKER_USER}" --password-stdin
else
  echo "请输入 Docker Hub 密码或 Personal Access Token (输入不可见):"
  docker login -u "${DOCKER_USER}"
fi

echo ""
echo "请选择构建模式:"
echo "  1) 本机架构快速构建并推送 (推荐，速度快)"
echo "  2) 多架构构建并推送 linux/amd64 + linux/arm64 (需支持 buildx)"
read -rp "请输入选项 [1/2] (默认 1): " MODE
MODE="${MODE:-1}"

if [ "${MODE}" = "2" ]; then
  docker buildx create --name multiarch-builder --use 2>/dev/null || docker buildx use multiarch-builder
  docker buildx build \
    --platform linux/amd64,linux/arm64 \
    -t "${FULL_IMAGE}" \
    --push .
else
  docker build -t "${FULL_IMAGE}" .
  docker push "${FULL_IMAGE}"
fi

echo ""
echo "✅ 推送完成！任意服务器均可通过以下命令一键启动："
echo "docker run -d --name domain-drop-monitor --restart unless-stopped -p 8080:8080 -v \$(pwd)/data:/app/data ${FULL_IMAGE}"
