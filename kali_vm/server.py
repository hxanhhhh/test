#!/usr/bin/env python3
"""Server tối giản chạy TRÊN máy Kali để web_sec_test gọi tool thật — ĐÃ GIA CỐ.

Phơi 2 endpoint mà analyzer/kali/client.py (KaliClient) mong đợi:

    GET  /health                       -> {status, auth_required, tools:{...}}
    POST /api/command  (cần token)     -> {stdout,stderr,return_code,success,timed_out,command}

Gia cố an toàn (khác bản thô trước đây):
  1. XÁC THỰC: /api/command yêu cầu header ``X-Auth-Token`` khớp biến môi trường
     ``KALI_API_TOKEN``. Chưa đặt token -> từ chối mọi lệnh (bắt buộc cấu hình).
  2. KHÔNG shell tùy ý: chỉ cho phép chương trình trong ALLOWED_TOOLS (danh sách
     công cụ pentest); chặn thay thế lệnh ``$() `` ``, chuỗi lệnh ``;``, nền ``&``…
  3. GIỚI HẠN MỤC TIÊU LAB: mọi host/URL trong lệnh phải là loopback/IP private.
  4. GHI RA tệp chỉ trong ``/tmp`` (và /dev/null|stdout|stderr).

Chạy trên VM Kali (giữ bind loopback, dùng SSH tunnel từ backend):
    export KALI_API_TOKEN="<chuỗi-bí-mật-dài>"
    pip install flask
    python3 server.py --ip 127.0.0.1 --port 5000      # mặc định bind loopback

Từ backend (WSL) mở tunnel:  ssh -fN -L 5000:127.0.0.1:5000 kali@<ip-kali>
rồi đặt KALI_URL=http://127.0.0.1:5000 và KALI_API_TOKEN giống trên Kali.
"""
import argparse
import ipaddress
import os
import re
import shlex
import shutil
import subprocess
from urllib.parse import urlparse

from flask import Flask, request, jsonify

app = Flask(__name__)
DEFAULT_TIMEOUT = int(os.environ.get("COMMAND_TIMEOUT", "300"))
API_TOKEN = os.environ.get("KALI_API_TOKEN", "")
# Allowlist mục tiêu lab THỰC TẾ (không mặc định cho mọi IP private). Loopback luôn
# được phép; IP private chỉ được phép nếu có trong đây. Dạng "ip,ip" qua env, vd:
#   export KALI_ALLOWED_TARGETS="172.28.245.115"
ALLOWED_TARGETS = {h.strip().lower()
                   for h in os.environ.get("KALI_ALLOWED_TARGETS", "").split(",")
                   if h.strip()}

# Công cụ pentest được phép gọi (chặn thực thi chương trình tùy ý).
ALLOWED_TOOLS = {
    # Recon / OSINT
    "nmap", "masscan", "rustscan", "naabu", "fping", "dig", "host", "nslookup",
    "whois", "dmitry", "traceroute", "theharvester", "enum4linux", "smbmap",
    "snmpwalk",
    # DNS & Web discovery
    "amass", "assetfinder", "subfinder", "dnsenum", "dnsrecon", "fierce",
    "gobuster", "dirb", "dirsearch", "feroxbuster", "ffuf", "httpx", "nikto",
    "whatweb", "wafw00f",
    # Web crawling & content
    "katana", "hakrawler", "gau", "waybackurls", "paramspider", "photon",
    "linkfinder", "getjs", "arjun",
    # Vuln scanners
    "nuclei", "wpscan", "wapiti", "dalfox", "skipfish", "joomscan",
    # Exploitation
    "sqlmap", "commix", "nosqlmap", "tplmap", "xsser", "searchsploit",
    # Passwords / auth
    "hydra", "medusa", "ncrack", "patator", "john", "crackmapexec", "cewl",
    # SSL/TLS
    "sslscan", "sslyze", "testssl", "testssl.sh", "tlssled",
    # Trợ giúp tối thiểu (được phép trong pipeline tool)
    "curl", "printf", "echo",
}

# Công cụ liệt kê ở /health (gồm commix/katana/hakrawler/arjun theo yêu cầu).
HEALTH_TOOLS = ["nmap", "nikto", "sqlmap", "nuclei", "gobuster", "ffuf", "whatweb",
                "sslscan", "hydra", "wpscan", "dalfox", "commix", "katana",
                "hakrawler", "arjun"]

# An toàn theo lớp, PHÂN BIỆT dữ liệu tham số với cú pháp shell:
#  - Thay-thế-lệnh: cấm KỂ CẢ trong dấu nháy (bộ công cụ không bao giờ dùng hợp lệ).
#  - Ký tự điều khiển: chỉ nguy hiểm khi NGOÀI dấu nháy; trong nháy là dữ liệu tham số
#    hợp lệ (vd URL '?id=1&Submit=Submit', hay danh sách URL ngăn bằng xuống dòng).
_SUBST_FORBIDDEN = ("`", "$(", "${")
_CTRL_FORBIDDEN = (";", "\n", "\r", "(", ")", "<")
_QUOTED = re.compile(r"'[^']*'|\"[^\"]*\"")
_REDIR_OK_EXACT = {"/dev/null", "/dev/stdout", "/dev/stderr"}
_REDIR_OK_PREFIX = ("/tmp/",)


def is_lab_host(host):
    """Loopback/localhost luôn OK; mục tiêu CÔNG KHAI bị chặn; IP PRIVATE chỉ được
    phép khi có trong KALI_ALLOWED_TARGETS (không mặc định mở toàn bộ dải private)."""
    if not host:
        return False
    host = host.lower()
    if host in ("localhost", "localhost.localdomain"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.is_loopback:
        return True
    if not ip.is_private:
        return False
    return host in ALLOWED_TARGETS


def extract_hosts(command):
    """Trích mọi host xuất hiện trong lệnh: trong URL http(s) và IPv4 trần."""
    hosts = set()
    for u in re.findall(r"https?://[^\s'\"]+", command):
        h = urlparse(u).hostname
        if h:
            hosts.add(h)
    for ip in re.findall(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])", command):
        hosts.add(ip)
    return hosts


def _redirects_ok(command):
    for tgt in re.findall(r"\d*>>?\s*([^\s|&><]+)", command):
        if tgt in _REDIR_OK_EXACT or tgt.startswith(_REDIR_OK_PREFIX):
            continue
        return False, f"ghi ra đường dẫn không cho phép: {tgt}"
    return True, ""


def validate_command(command):
    """Trả (ok, lý do). PHÂN BIỆT dữ liệu tham số (trong dấu nháy) với CÚ PHÁP shell.

    1) Thay-thế-lệnh (` $( ${): cấm kể cả trong dấu nháy.
    2) Ký tự điều khiển (; & newline ( ) <): chỉ xét trên 'bộ khung' đã bỏ phần trong
       dấu nháy -> URL '?a=1&b=2' hay danh sách URL nhiều dòng (đã nháy) KHÔNG bị nhầm.
    3) Allowlist chương trình theo từng đoạn (&& hoặc |); redirect chỉ ra /tmp hoặc /dev/*.
    4) Mọi host trong lệnh phải là mục tiêu lab (loopback / IP private đã allowlist)."""
    if any(s in command for s in _SUBST_FORBIDDEN):
        return False, "cấm thay thế lệnh (ký tự ` hoặc $( hoặc ${ )"
    # Bộ khung: thay phần DỮ LIỆU trong dấu nháy bằng khoảng trắng, chỉ còn CÚ PHÁP.
    skeleton = _QUOTED.sub(" ", command)
    if any(c in skeleton for c in _CTRL_FORBIDDEN):
        return False, "ký tự điều khiển shell ngoài dấu nháy không cho phép (; newline ( ) <)"
    if "&" in skeleton.replace("&&", ""):
        return False, "ký tự '&' (chạy nền) ngoài dấu nháy không cho phép"
    ok, why = _redirects_ok(skeleton)
    if not ok:
        return False, why
    for seg in re.split(r"&&|\|", skeleton):
        seg = seg.strip()
        if not seg:
            return False, "có đoạn lệnh rỗng"
        try:
            parts = shlex.split(seg)
        except ValueError:
            return False, "không phân tích được lệnh"
        if not parts:
            return False, "có đoạn lệnh rỗng"
        prog = os.path.basename(parts[0])
        if prog not in ALLOWED_TOOLS:
            return False, f"chương trình không được phép: {prog}"
    bad = sorted(h for h in extract_hosts(command) if not is_lab_host(h))
    if bad:
        return False, "mục tiêu ngoài phạm vi lab: " + ", ".join(bad)
    return True, ""


def _authorized(req):
    """/api/command bắt buộc có token khớp KALI_API_TOKEN (phải cấu hình trước)."""
    if not API_TOKEN:
        return False
    return req.headers.get("X-Auth-Token", "") == API_TOKEN


@app.get("/health")
def health():
    """Báo server sống + token có bật không + tool nào đã cài (không cần token)."""
    return jsonify({
        "status": "ok",
        "auth_required": bool(API_TOKEN),
        "tools": {t: bool(shutil.which(t)) for t in HEALTH_TOOLS},
    })


@app.post("/api/command")
def run_command():
    """Chạy một lệnh pentest trên Kali (có xác thực + allowlist + giới hạn lab)."""
    if not _authorized(request):
        msg = ("Unauthorized: thiếu/sai X-Auth-Token"
               if API_TOKEN else
               "Server chưa đặt KALI_API_TOKEN nên từ chối mọi lệnh (hãy cấu hình token).")
        return jsonify({"error": msg, "success": False, "stdout": "", "stderr": msg,
                        "return_code": -1}), 401

    data = request.get_json(silent=True) or {}
    command = (data.get("command") or "").strip()
    if not command:
        return jsonify({"error": "Command parameter is required"}), 400

    ok, reason = validate_command(command)
    if not ok:
        return jsonify({"error": f"Từ chối lệnh: {reason}", "success": False,
                        "stdout": "", "stderr": reason, "return_code": -1,
                        "command": command}), 403

    timeout = int(data.get("timeout") or DEFAULT_TIMEOUT)
    try:
        proc = subprocess.run(command, shell=True, capture_output=True,
                              text=True, timeout=timeout)
        return jsonify({
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "return_code": proc.returncode,
            "success": proc.returncode == 0,
            "timed_out": False,
            "command": command,
        })
    except subprocess.TimeoutExpired as exc:
        return jsonify({
            "stdout": exc.stdout or "",
            "stderr": exc.stderr or "",
            "return_code": -1,
            "success": False,
            "timed_out": True,
            "command": command,
        })
    except Exception as exc:  # noqa: BLE001
        return jsonify({
            "stdout": "", "stderr": str(exc), "return_code": -1,
            "success": False, "timed_out": False, "command": command,
        }), 500


def parse_args():
    ap = argparse.ArgumentParser(description="Server tool Kali tối giản (đã gia cố) cho web_sec_test")
    ap.add_argument("--ip", default="127.0.0.1",
                    help="IP bind. GIỮ 127.0.0.1 và dùng SSH tunnel (an toàn). "
                         "Chỉ dùng 0.0.0.0 khi đã có tường lửa giới hạn nguồn.")
    ap.add_argument("--port", type=int, default=5000, help="Cổng (mặc định 5000).")
    return ap.parse_args()


if __name__ == "__main__":
    args = parse_args()
    if not API_TOKEN:
        print("[kali_vm] CẢNH BÁO: chưa đặt KALI_API_TOKEN -> /api/command sẽ từ chối "
              "mọi lệnh. Hãy: export KALI_API_TOKEN=\"<chuỗi bí mật>\" rồi chạy lại.")
    print(f"[kali_vm] Server (gia cố) chạy tại {args.ip}:{args.port}  (Ctrl+C để dừng)")
    app.run(host=args.ip, port=args.port)
