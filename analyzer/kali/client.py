"""Client HTTP tới MCP-Kali-Server (kali_server.py chạy trên máy Kali).

Dùng endpoint chung ``POST /api/command`` để chạy công cụ pentest thật (nmap,
nikto, sqlmap, nuclei, sslscan, whatweb...) và ``GET /health`` để kiểm tra kết nối.

Cấu hình địa chỉ Kali qua biến môi trường ``KALI_URL`` (mặc định
http://127.0.0.1:5000 — đúng khi Django chạy CÙNG máy Kali; nếu khác máy thì đặt
KALI_URL=http://<ip-kali>:5000).
"""
import os

import requests

DEFAULT_URL = "http://127.0.0.1:5000"


def resolve_url():
    """Lấy địa chỉ máy Kali: ưu tiên settings.KALI_URL (Django), rồi biến môi
    trường KALI_URL, cuối cùng mặc định localhost:5000."""
    try:
        from django.conf import settings
        url = getattr(settings, "KALI_URL", None)
        if url:
            return url
    except Exception:
        pass
    return os.environ.get("KALI_URL", DEFAULT_URL)


def resolve_token():
    """Token xác thực tới Kali: ưu tiên settings.KALI_API_TOKEN rồi biến môi trường."""
    try:
        from django.conf import settings
        tok = getattr(settings, "KALI_API_TOKEN", None)
        if tok:
            return tok
    except Exception:
        pass
    return os.environ.get("KALI_API_TOKEN", "")


# Giữ tên cũ cho tương thích (một số chỗ import KALI_URL).
KALI_URL = resolve_url()


class KaliClient:
    def __init__(self, base_url=None, timeout=300, token=None):
        self.base_url = (base_url or resolve_url()).rstrip("/")
        self.timeout = timeout
        self.token = token if token is not None else resolve_token()

    def _headers(self):
        return {"X-Auth-Token": self.token} if self.token else {}

    def health(self):
        try:
            r = requests.get(f"{self.base_url}/health", timeout=10)
            r.raise_for_status()
            return r.json()
        except Exception as e:
            return {"error": str(e)}

    def run(self, command, timeout=None):
        """Chạy một lệnh trên Kali qua /api/command (kèm token). Trả dict chuẩn.

        Truyền 'timeout' XUỐNG server để server dành đúng ngần đó cho tiến trình
        (trước đây server dùng DEFAULT_TIMEOUT=300 nên tool bị cắt ở 300s). HTTP đợi
        thêm +30s để nhận kết quả server tự xử lý timeout (có stdout một phần)."""
        t = int(timeout or self.timeout)
        try:
            r = requests.post(f"{self.base_url}/api/command",
                              json={"command": command, "timeout": t},
                              headers=self._headers(), timeout=t + 30)
            r.raise_for_status()
            data = r.json()
            data.setdefault("command", command)
            return data
        except Exception as e:
            return {"success": False, "stdout": "", "stderr": str(e),
                    "error": str(e), "command": command, "return_code": -1}
