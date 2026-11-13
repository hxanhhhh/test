"""Arjun – dò tham số ẩn

Tool Kali độc lập (1 file = 1 tool) để dễ debug. Chỉ chạy trên host lab
(loopback/IP private) nhờ guard(); sửa lệnh tại build_command().
"""
import shlex

from analyzer.kali.base import guard, blocked, run_url_tool, target_host

NAME = "arjun"
TITLE = "Arjun – dò tham số ẩn"
DESCRIPTION = "Phát hiện tham số HTTP ẩn rồi xuất URL kèm tham số để quét SQLi/XSS."
CATEGORY = "web_crawling_content"
PARAM = "url"
TIMEOUT = 240


def build_command(value):
    # -oT /dev/stdout: in URL kèm tham số tìm được (run_url_tool trích ra để feed tiếp).
    return f"arjun -u {shlex.quote(value)} -oT /dev/stdout 2>/dev/null"


def register(reg, client):
    @reg.tool(name=NAME, title=TITLE, category=CATEGORY,
              description=DESCRIPTION, params=[PARAM])
    def _run(**kw):
        value = str(kw.get(PARAM, "") or "")
        if not guard(value):
            return blocked(NAME, value)
        return run_url_tool(client, NAME, build_command(value), TIMEOUT,
                            host=target_host(value))
    return _run
