#!/usr/bin/env bash
# Cập nhật kho tri thức RAG (CVE từ NVD -> ChromaDB), chạy ĐỊNH KỲ an toàn.
#
# Dùng tay:   bash scripts/update_rag.sh
# Qua cron:   do crontab gọi (xem scripts/install_rag_cron.sh). Lịch mặc định
#             Chủ nhật 03:00 hằng tuần.
#
# An toàn cho job không người trông:
#   - flock: không chạy chồng nếu lần trước chưa xong.
#   - Backup cve_data/ trước khi fetch; nếu NVD trả rỗng/hỏng làm một file CVE
#     mất dữ liệu thì KHÔI PHỤC file đó từ backup (không để RAG bị bào mòn).
#   - Chỉ rebuild ChromaDB sau khi fetch xong; rebuild lỗi thì giữ kho cũ.
#   - Ghi log kèm thời gian vào logs/update_rag.log (được .gitignore).
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PY=".venv/bin/python"
KB="analyzer/knowledge_base/cve_data"
LOG_DIR="logs"
LOG="$LOG_DIR/update_rag.log"
LOCK="$LOG_DIR/update_rag.lock"

mkdir -p "$LOG_DIR"

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" | tee -a "$LOG"; }

# --- chống chạy chồng ---
exec 9>"$LOCK"
if ! flock -n 9; then
  log "BỎ QUA: một lần update_rag khác đang chạy (lock $LOCK)."
  exit 0
fi

# Nạp NVD_API_KEY từ .env nếu có (để đỡ rate-limit).
if [ -f .env ]; then
  # shellcheck disable=SC1091
  set -a; . ./.env; set +a
fi

if [ ! -x "$PY" ]; then
  log "LỖI: không thấy venv python ($PY). Tạo venv trước: python3 -m venv .venv"
  exit 1
fi

log "===== BẮT ĐẦU cập nhật RAG ====="

# --- backup cve_data trước khi fetch ---
BACKUP="$(mktemp -d)"
if [ -d "$KB" ]; then
  cp -a "$KB/." "$BACKUP/" 2>/dev/null || true
  log "Đã backup $KB -> $BACKUP"
fi

# --- 1) fetch CVE từ NVD ---
log "1/3 Tải CVE từ NVD..."
"$PY" -m analyzer.fetch_nvd_cve >>"$LOG" 2>&1
log "   fetch xong (rc=$?)."

# --- 2) validate: file CVE nào bị rỗng/hỏng thì khôi phục từ backup ---
log "2/3 Kiểm tra tính toàn vẹn dữ liệu CVE..."
restored=0
for f in "$KB"/cve_*.json; do
  [ -e "$f" ] || continue
  n="$("$PY" - "$f" <<'PYEOF'
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
    print(len(d.get("CVE_Items", [])))
except Exception:
    print(-1)
PYEOF
)"
  if [ "$n" -le 0 ]; then
    base="$(basename "$f")"
    if [ -f "$BACKUP/$base" ]; then
      cp -a "$BACKUP/$base" "$f"
      log "   KHÔI PHỤC $base (fetch trả về rỗng/hỏng: $n)."
      restored=$((restored+1))
    else
      log "   CẢNH BÁO $base rỗng/hỏng ($n) và không có backup."
    fi
  else
    log "   OK $(basename "$f"): $n CVE."
  fi
done
log "   Đã khôi phục $restored file."

# --- 3) rebuild ChromaDB ---
log "3/3 Dựng lại ChromaDB..."
if "$PY" -m analyzer.rebuild_rag >>"$LOG" 2>&1; then
  log "   rebuild_rag OK."
else
  log "   LỖI rebuild_rag — kho vector cũ được giữ nguyên."
fi

rm -rf "$BACKUP"

# Giữ log không phình: chỉ giữ 2000 dòng cuối.
if [ -f "$LOG" ]; then
  tail -n 2000 "$LOG" > "$LOG.tmp" && mv "$LOG.tmp" "$LOG"
fi

log "===== HOÀN THÀNH cập nhật RAG ====="
