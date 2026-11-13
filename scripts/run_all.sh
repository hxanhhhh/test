#!/usr/bin/env bash
# Khởi động toàn bộ hệ thống để test.
# Cách dùng (từ gốc repo):   bash scripts/run_all.sh
# Đổi model LLM:             OLLAMA_MODEL=qwen2.5-coder:3b bash scripts/run_all.sh
# Nạp CVE mới từ NVD:        SEED_RAG=1 bash scripts/run_all.sh
set -e
cd "$(dirname "$0")/.."

MODEL="${OLLAMA_MODEL:-qwen2.5:7b-instruct}"
export OLLAMA_MODEL="$MODEL"
# Máy Kali (VM VirtualBox host-only). Ghi đè: KALI_URL=http://<ip-kali>:5000 bash scripts/run_all.sh
export KALI_URL="${KALI_URL:-http://192.168.56.103:5000}"
# SEED_RAG=1 để tự nạp CVE từ NVD + dựng lại RAG (cần mạng; đặt NVD_API_KEY nếu có).

echo "==> 1/6 Môi trường Python + phụ thuộc"
if [ ! -d .venv ]; then python3 -m venv .venv; fi
# shellcheck disable=SC1091
source .venv/bin/activate
pip install -q -r requirements.txt

echo "==> 2/6 Ollama (model: $MODEL)"
if ! curl -sf http://localhost:11434/api/tags >/dev/null 2>&1; then
  echo "    Khởi động ollama serve (log: /tmp/ollama.log)"
  nohup ollama serve >/tmp/ollama.log 2>&1 &
  for i in $(seq 1 15); do
    curl -sf http://localhost:11434/api/tags >/dev/null 2>&1 && break
    sleep 1
  done
fi
if ! ollama list 2>/dev/null | grep -q "${MODEL%%:*}"; then
  echo "    Tải model $MODEL (lần đầu có thể lâu)..."
  ollama pull "$MODEL"
fi

echo "==> 3/6 Lab DVWA / Juice Shop"
if command -v docker >/dev/null 2>&1; then
  docker compose -f docker-compose.lab.yml up -d || echo "    (bỏ qua lab nếu docker lỗi)"
  echo "    DVWA: http://127.0.0.1:4280/  ·  Juice Shop: http://127.0.0.1:3000/"
  echo "    Lần đầu DVWA: mở /setup.php -> Create/Reset Database, đăng nhập admin/password"
else
  echo "    Không thấy docker — bỏ qua lab (phần Agent/bảo mật vẫn test được với site khác)."
fi

echo "==> 4/6 Cơ sở dữ liệu"
python manage.py migrate

echo "==> 5/6 Kho tri thức RAG (CVE + hướng dẫn)"
if [ "${SEED_RAG:-0}" = "1" ]; then
  echo "    Tải CVE từ NVD..."
  python -m analyzer.fetch_nvd_cve \
    || echo "    (tải NVD lỗi — dùng dữ liệu CVE sẵn có trong knowledge_base/)"
  echo "    Dựng lại ChromaDB..."
  python -m analyzer.rebuild_rag || echo "    (dựng RAG lỗi — đối chiếu CVE sẽ không khả dụng)"
elif [ ! -d "${CHROMA_PATH:-chroma_data}" ]; then
  echo "    Chưa có kho vector — dựng từ knowledge_base/ sẵn có (không cần mạng)..."
  python -m analyzer.rebuild_rag || echo "    (dựng RAG lỗi — đối chiếu CVE sẽ không khả dụng)"
else
  echo "    Dùng kho RAG hiện có. Đặt SEED_RAG=1 để tải CVE mới từ NVD và dựng lại."
fi

echo "    Kali: $KALI_URL"
if curl -sf --max-time 3 "$KALI_URL/health" >/dev/null 2>&1; then
  echo "    Kali: online"
else
  echo "    Kali: offline — bật kali_vm/server.py trên VM hoặc đặt KALI_URL đúng IP"
fi

echo "==> 6/6 Web server"
echo "    Mở http://127.0.0.1:8000/   (Ctrl+C để dừng)"
python manage.py runserver
