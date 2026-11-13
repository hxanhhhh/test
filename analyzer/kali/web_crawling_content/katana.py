"""Katana – crawler

Tool Kali độc lập (1 file = 1 tool) để dễ debug. Chỉ chạy trên host lab
(loopback/IP private) nhờ guard(); sửa lệnh tại build_command().
"""
import shlex

from analyzer.kali.base import guard, blocked, run_url_tool, target_host

NAME = "katana"
TITLE = "Katana – crawler"
DESCRIPTION = "Thu thập URL/endpoint (crawl sâu + JS) làm đầu vào quét lỗ hổng."
CATEGORY = "web_crawling_content"
PARAM = "url"
TIMEOUT = 240


def build_command(value):
    # -d 2: sâu 2 cấp; -jc: phân tích JS (cần cho SPA như Juice Shop);
    # -kf all: theo known-files; -c 10: 10 luồng.
    return f"katana -u {shlex.quote(value)} -silent -d 2 -jc -kf all -c 10"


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
