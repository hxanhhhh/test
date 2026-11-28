#!/usr/bin/env bash
# Cài (hoặc cập nhật) cron job tự động cập nhật RAG hằng tuần cho user hiện tại.
#
# Dùng:        bash scripts/install_rag_cron.sh
# Đổi lịch:    CRON_SCHEDULE="0 4 * * 1" bash scripts/install_rag_cron.sh   # 4h sáng thứ Hai
# Gỡ:          bash scripts/install_rag_cron.sh --uninstall
#
# Mặc định: Chủ nhật 03:00 hằng tuần  (0 3 * * 0).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="$ROOT/scripts/update_rag.sh"
MARKER="# web_sec_test:update_rag"
SCHEDULE="${CRON_SCHEDULE:-0 3 * * 0}"

# Lấy crontab hiện có, bỏ mọi dòng job cũ của ta (theo marker).
current="$(crontab -l 2>/dev/null | grep -vF "$MARKER" || true)"

if [ "${1:-}" = "--uninstall" ]; then
  if [ -n "$current" ]; then printf '%s\n' "$current" | crontab -; else crontab -r 2>/dev/null || true; fi
  echo "Đã gỡ cron job update_rag."
  exit 0
fi

line="$SCHEDULE /bin/bash $SCRIPT >/dev/null 2>&1 $MARKER"
{ [ -n "$current" ] && printf '%s\n' "$current"; printf '%s\n' "$line"; } | crontab -

echo "Đã cài cron job:"
echo "  $line"
echo "Lịch: $SCHEDULE  (phút giờ ngày tháng thứ)"
echo "Log mỗi lần chạy: $ROOT/logs/update_rag.log"
