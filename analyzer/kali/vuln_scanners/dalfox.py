"""Dalfox – quét XSS (hỗ trợ batch nhiều URL + cookie phiên)."""
import re
import shlex

from analyzer.kali.base import guard, blocked, finding

NAME = "dalfox"
# --worker 5 + --delay 50 (ms): giảm đồng thời để không làm target (SPA/Node)
# quá tải và chết giữa chừng. Trước đây --worker 20 góp phần làm Juice Shop crash.
OPTS = "--silence --no-color --skip-bav --worker 5 --delay 50 --timeout 10"


def _parse(stdout):
    pocs = [ln.strip() for ln in stdout.splitlines()
            if "[POC]" in ln or ln.strip().startswith("[V]") or "[VULN]" in ln]
    findings = []
    for ln in pocs[:15]:
        findings.append(finding(NAME, "High", "XSS (dalfox xác nhận)", ln[:400],
                                "Mã hóa output theo ngữ cảnh (HTML/JS/attr); áp dụng CSP."))
    if not findings:
        findings.append(finding(NAME, "Info", "dalfox không xác nhận XSS",
                                "Không tìm thấy điểm XSS phản hồi ở các tham số đã thử.",
                                "Kiểm thử thêm DOM-XSS/stored hoặc thủ công."))
    return findings


def register(reg, client):
    @reg.tool(name=NAME, title="Dalfox – quét XSS", category="vuln_scanners",
              description="Quét XSS trên tham số URL. Chạy batch nhiều URL, hỗ trợ cookie.",
              params=["url"])
    def dalfox(url, urls=None, cookie=""):
        targets = [u for u in (urls or []) if u] or ([url] if url else [])
        targets = list(dict.fromkeys(targets))
        if not targets:
            return {"ok": False, "tool": NAME, "command": "",
                    "findings": [finding(NAME, "Info", "Bỏ qua dalfox",
                                         "Không có URL mục tiêu.", "")], "raw": ""}
        for t in targets:
            if not guard(t):
                return blocked(NAME, t)

        cookie_flag = f" --cookie {shlex.quote(cookie)}" if cookie else ""
        if len(targets) > 1:
            tmp = "/tmp/wst_dalfox_targets.txt"
            write = f"printf %s {shlex.quote(chr(10).join(targets))} > {tmp}"
            cmd = f"{write} && dalfox file {tmp} {OPTS}{cookie_flag}"
        else:
            cmd = f"dalfox url {shlex.quote(targets[0])} {OPTS}{cookie_flag}"

        res = client.run(cmd, timeout=360)
        stdout = res.get("stdout", "") or ""
        return {"ok": res.get("success", False), "tool": NAME, "command": cmd,
                "findings": _parse(stdout), "raw": stdout[:4000]}
    return dalfox
