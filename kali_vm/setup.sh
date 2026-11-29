#!/bin/bash
# Setup Kali MCP Server trên máy ảo Kali Linux
# Dùng: bash setup.sh

set -e

echo "=== Cài đặt dependencies ==="
pip install fastmcp httpx-sse --break-system-packages 2>/dev/null \
  || pip install fastmcp httpx-sse

echo "=== Khởi chạy Kali MCP Server ==="
pkill -f "mcp_server.py" 2>/dev/null || true
sleep 1
nohup python3 ~/mcp_server.py --host 0.0.0.0 --port 5000 > /tmp/kali_mcp.log 2>&1 &
echo "MCP Server started on port 5000 (PID: $!)"

sleep 2
curl -sf http://localhost:5000/sse >/dev/null 2>&1 \
  && echo " -> MCP Server HEALTHY (SSE endpoint OK)" \
  || echo " -> Đang khởi động, kiểm tra: tail -f /tmp/kali_mcp.log"
