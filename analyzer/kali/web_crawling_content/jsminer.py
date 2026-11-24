"""JS endpoint miner – moi endpoint/param URL từ các JS bundle.

Dành cho SPA (Angular/React như Juice Shop): HTML gần như rỗng, crawler
(katana/hakrawler) chỉ thấy URL gốc. Nhưng JS bundle chứa sẵn đường dẫn API
và cả chuỗi tham số (vd `/rest/products/search?q=`). Tool này:
  1. tải trang gốc -> lọc tên file *.js
  2. tải toàn bộ JS -> grep các path dạng (/rest|/api|/graphql)/...?param=
  3. ghép base_url thành URL tuyệt đối, '=' trống thì thêm giá trị thử

Tự chứa (chỉ dùng curl + grep + sed trên Kali), KHÔNG phụ thuộc tool ngoài.
Trả về ``urls`` như các crawler khác để feed select_param_urls -> sqlmap/dalfox.
"""
import shlex

from analyzer.kali.base import guard, blocked, run_url_tool, target_host

NAME = "jsminer"
TITLE = "JS endpoint miner – moi API/param từ JS bundle"
DESCRIPTION = ("Moi endpoint & URL có tham số từ JS bundle của SPA "
               "(bù cho crawler không render JS).")
CATEGORY = "web_crawling_content"
PARAM = "url"
TIMEOUT = 120

# Đường dẫn API hay gặp + có kèm tham số (?name= hoặc ?name=val).
ENDPOINT_RE = r'(/rest|/api|/graphql)/[a-zA-Z0-9/_.-]*\?[a-zA-Z0-9_]+=?'


def build_command(value):
    b = shlex.quote(value.rstrip("/"))
    rx = shlex.quote(ENDPOINT_RE)
    tmp = "/tmp/wst_jsminer.$$"
    # - lấy tên .js từ trang gốc; tải hết vào tmp
    # - grep path?param, bỏ trùng; ghép base_url; '=' cuối -> '=test' cho sqlmap có giá trị
    return (
        f"B={b}; "
        f"idx=$(curl -s -m 15 \"$B/\"); "
        f"js=$(printf '%s' \"$idx\" | grep -oE '[a-zA-Z0-9_.-]+\\.js' | sort -u); "
        f"for f in $js; do curl -s -m 15 \"$B/$f\"; done > {tmp} 2>/dev/null; "
        f"grep -hoE {rx} {tmp} 2>/dev/null | sort -u "
        f"| sed -E 's/=$/=test/' | sed \"s#^#$B#\"; "
        f"rm -f {tmp}"
    )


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
