"""hakrawler – crawler nhanh

Tool Kali độc lập (1 file = 1 tool) để dễ debug. Chỉ chạy trên host lab
(loopback/IP private) nhờ guard(); sửa lệnh tại build_command().
"""
import shlex

from analyzer.kali.base import guard, blocked, run_url_tool, target_host

NAME = "hakrawler"
TITLE = "hakrawler – crawler nhanh"
DESCRIPTION = "Thu thập link/endpoint làm đầu vào quét lỗ hổng."
CATEGORY = "web_crawling_content"
PARAM = "url"
TIMEOUT = 120


def build_command(value):
    # -d 2: sâu 2 cấp; -u: URL duy nhất; -insecure cho lab self-signed.
    return f"echo {shlex.quote(value)} | hakrawler -d 2 -u -insecure"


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
