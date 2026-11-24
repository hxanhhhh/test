"""Điều phối chuỗi tool Kali trên một mục tiêu lab.

Hai chế độ:
  * run_pipeline(): PIPELINE CỐ ĐỊNH (lõi, không cần LLM) — ổn định khi demo.
      recon(nmap) -> theo dịch vụ chọn scanner -> vuln -> khai thác (nếu có URL/param)
  * run_agent():  LỚP AGENT chọn tool 2 cấp (nhóm -> tool) bằng LLM (Ollama).
      Nếu LLM lỗi/không có, tự fallback về run_pipeline().

Mọi tool đều đã guard() chỉ chạy host lab. Orchestrator kiểm guard một lần ở đầu.
"""
import json
from urllib.parse import urlparse

from analyzer.kali import build_registry
from analyzer.kali.base import finding, guard, target_host

# Cổng/dịch vụ coi là web.
WEB_PORTS = {80, 443, 8080, 8000, 8443, 8888, 3000, 5000}
HTTPS_PORTS = {443, 8443}
SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
# Chỉ các tool auto-chạy được (tham số nằm trong tập này) mới cho agent chọn.
AUTO_PARAMS = {"target", "url", "cookie"}


# ----------------------------------------------------------------------------
# Tiện ích
# ----------------------------------------------------------------------------
def _is_web(services):
    for s in services:
        if s.get("port") in WEB_PORTS or "http" in (s.get("name", "") or "").lower():
            return True
    return False


def _is_https(services):
    for s in services:
        name = (s.get("name", "") or "").lower()
        if s.get("port") in HTTPS_PORTS or "https" in name or "ssl" in name:
            return True
    return False


def _default_url(host, https):
    scheme = "https" if https else "http"
    return f"{scheme}://{host}"


def _summary(findings, n_tools):
    counts = {s: 0 for s in SEV_ORDER}
    for f in findings:
        sev = f.get("severity", "Info")
        counts[sev] = counts.get(sev, 0) + 1
    counts["total"] = len(findings)
    counts["tools_run"] = n_tools
    return counts


def _dedup(findings):
    """Bỏ finding trùng (cùng tool/severity/title/description) nhưng giữ thứ tự."""
    seen, out = set(), []
    for f in findings:
        key = (f.get("tool"), f.get("severity"), f.get("title"), f.get("description"))
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def _auto_kwargs(params, host, url, cookie):
    """Điền tham số tự động cho một tool từ ngữ cảnh."""
    kw = {}
    for p in params:
        if p == "target":
            kw[p] = host
        elif p == "url":
            kw[p] = url
        elif p == "cookie":
            kw[p] = cookie or ""
    return kw


# ----------------------------------------------------------------------------
# PIPELINE CỐ ĐỊNH
# ----------------------------------------------------------------------------
# Tool crawl/mining param — chạy để khám phá bề mặt tấn công.
DISCOVERY_TOOLS = ["katana", "hakrawler", "jsminer", "arjun"]
MAX_PARAM_URLS = 25  # giới hạn số URL feed sang sqlmap/dalfox cho đỡ lâu.


def _http_status(client, url):
    """Trả mã HTTP (int) của URL qua curl trên Kali; 0 nếu không phản hồi."""
    try:
        cmd = (f"curl -s -m 5 -o /dev/null -w '%{{http_code}}' "
               f"{json.dumps(url)}")
        out = (client.run(cmd, timeout=15).get("stdout", "") or "").strip()
        return int(out) if out.isdigit() else 0
    except Exception:
        return 0


def _alive(client, url):
    """Target còn phục vụ? (có mã HTTP khác 000). Tránh khai thác vào khoảng không."""
    return _http_status(client, url) != 0


def select_param_urls(urls, host, base_url=None, limit=MAX_PARAM_URLS):
    """Lọc danh sách URL -> chỉ URL CÙNG HOST và CÓ THAM SỐ (để test SQLi/XSS).

    base_url (nếu có tham số) luôn đứng đầu. Thuần, không I/O -> test được riêng.
    """
    out = []
    if base_url and "?" in base_url:
        out.append(base_url)
    for u in urls or []:
        if "?" not in u or u in out:
            continue
        if host and (urlparse(u).hostname or "") != host:
            continue
        out.append(u)
    return out[:limit]


def run_pipeline(target, url=None, cookie="", client=None, on_step=None):
    """Pipeline: recon -> khám phá bề mặt tấn công -> quét lỗ hổng -> khai thác.

    on_step(step_dict) được gọi sau mỗi tool (cho UI stream)."""
    host = target_host(target)
    if not guard(host):
        return {"ok": False, "lab": False, "target": host, "steps": [],
                "findings": [], "summary": _summary([], 0),
                "error": "Mục tiêu không phải host lab (loopback/IP private)."}

    client = client or build_registry().client
    reg = build_registry(client)
    steps, findings = [], []

    def _run(tool, **kw):
        res = reg.call(tool, **kw)
        fs = res.get("findings", []) or []
        step = {"tool": tool, "title": reg.tools.get(tool, {}).get("title", tool),
                "ok": res.get("ok", False), "command": res.get("command", ""),
                "n_findings": len(fs), "findings": fs, "raw": res.get("raw", "")}
        steps.append(step)
        findings.extend(fs)
        if on_step:
            on_step(step)
        return res

    def _note(tool, msg):
        """Ghi một bước 'đã bỏ qua' (không chạy tool) để UI/stream thấy lý do."""
        f = finding(tool, "Info", f"{tool}: bỏ qua",
                    msg, "Khởi động lại target rồi chạy lại khai thác.")
        step = {"tool": tool, "title": tool, "ok": False, "command": "",
                "n_findings": 1, "findings": [f], "raw": msg}
        steps.append(step)
        findings.append(f)
        if on_step:
            on_step(step)

    # 1) Recon
    nmap_res = _run("nmap", target=host)
    services = nmap_res.get("services", []) or []
    web = bool(url) or _is_web(services)
    https = _is_https(services) or (url or "").lower().startswith("https")
    base_url = url or _default_url(host, https)

    param_urls = []
    if web:
        # 2) Nhận diện công nghệ
        _run("whatweb", url=base_url)

        # 3) Khám phá bề mặt tấn công: crawl + mining tham số.
        discovered = []
        for tool in DISCOVERY_TOOLS:
            res = _run(tool, url=base_url)
            discovered.extend(res.get("urls", []) or [])
        param_urls = select_param_urls(discovered, host, base_url=base_url)

        # 4) Quét lỗ hổng web
        _run("nuclei", url=base_url)
        _run("nikto", url=base_url)
        if https:
            _run("sslscan", target=host)

        # 5) Khai thác — nhưng chỉ khi target còn sống (tránh fuzz vào khoảng không
        #    nếu bước trước đã làm nó chết). Kiểm tra trước mỗi tool nặng.
        if _alive(client, base_url):
            _run("sqlmap", url=base_url, urls=param_urls or None, cookie=cookie, crawl=True)
        else:
            _note("sqlmap", "Bỏ qua khai thác (target không phản hồi)")
        if _alive(client, base_url):
            _run("dalfox", url=base_url, urls=param_urls or None, cookie=cookie)
        else:
            _note("dalfox", "Bỏ qua khai thác (target không phản hồi)")
    elif https:
        _run("sslscan", target=host)

    findings = _dedup(findings)
    ok = any(s["ok"] for s in steps) or bool(services)
    summary = _summary(findings, len(steps))
    summary["param_urls"] = len(param_urls)
    return {"ok": ok, "lab": True, "mode": "pipeline",
            "target": host, "url": base_url, "services": services,
            "attack_surface": param_urls,
            "steps": steps, "findings": findings, "summary": summary}


# ----------------------------------------------------------------------------
# LỚP AGENT (LLM chọn tool 2 cấp)
# ----------------------------------------------------------------------------
def _auto_catalog(reg):
    """Nhóm -> [(name, title)] cho các tool auto-chạy được (params ⊆ AUTO_PARAMS)."""
    cat = {}
    for t in reg.list():
        if set(t["params"]) <= AUTO_PARAMS:
            cat.setdefault(t["category"], []).append((t["name"], t["title"]))
    return cat


def _ask_llm(prompt, timeout=60):
    from django.conf import settings
    import requests
    r = requests.post(settings.OLLAMA_URL, json={
        "model": settings.OLLAMA_MODEL, "prompt": prompt,
        "stream": False, "format": "json"}, timeout=timeout)
    r.raise_for_status()
    return json.loads(r.json()["response"])


def _agent_prompt(host, url, catalog, ran, findings, has_cookie: bool = False):
    lines = ["Bạn là agent kiểm thử bảo mật web trên LAB được phép.",
             f"Mục tiêu: host={host} url={url}",
             f"Phiên xác thực: {"có cookie đăng nhập (tự động gắn vào sqlmap/dalfox)" if has_cookie else "chưa có cookie"}.",
             "Chọn BƯỚC TIẾP THEO: một tool trong danh mục (theo nhóm).",
             "Quy tắc: recon nhẹ (whatweb), ưu tiên sqlmap/dalfox khi url có tham số truy vấn (?);",
             "tránh wpscan nếu không phải WordPress. Không lặp lại tool đã chạy.",
             "", "Danh mục tool (nhóm -> tool):"]
    for c, items in catalog.items():
        lines.append(f"- {c}: " + ", ".join(n for n, _ in items))
    lines.append("")
    lines.append("Đã chạy: " + (", ".join(ran) if ran else "(chưa có)"))
    lines.append(f"Số phát hiện hiện tại: {len(findings)}")
    tops = [f.get("title", "") for f in findings if f.get("severity") in ("Critical", "High", "Medium")]
    if tops:
        lines.append("Phát hiện đáng chú ý: " + "; ".join(tops[:8]))
    lines.append("")
    lines.append('Trả JSON: {"category":"<nhóm>","tool":"<tên tool>","reason":"<ngắn>"}')
    lines.append('Nếu đã đủ thông tin, trả {"done": true}.')
    return "\n".join(lines)


def run_agent(target, url=None, cookie="", client=None, max_steps=10, on_step=None):
    """Agent dùng LLM chọn tool từng bước. Lỗi LLM -> fallback run_pipeline()."""
    host = target_host(target)
    if not guard(host):
        return run_pipeline(target, url=url, cookie=cookie, client=client, on_step=on_step)

    client = client or build_registry().client
    reg = build_registry(client)
    catalog = _auto_catalog(reg)
    valid = {n for items in catalog.values() for n, _ in items}

    # Lấy https từ nmap đầu tiên để dựng URL mặc định.
    nmap_res = reg.call("nmap", target=host)
    services = nmap_res.get("services", []) or []
    target_url = url or _default_url(host, _is_https(services))

    steps, findings, ran = [], [], []

    def _record(tool, res):
        fs = res.get("findings", []) or []
        step = {"tool": tool, "title": reg.tools.get(tool, {}).get("title", tool),
                "ok": res.get("ok", False), "command": res.get("command", ""),
                "n_findings": len(fs), "findings": fs, "raw": res.get("raw", "")}
        steps.append(step); findings.extend(fs); ran.append(tool)
        if on_step:
            on_step(step)

    _record("nmap", nmap_res)

    for _ in range(max_steps - 1):
        try:
            pick = _ask_llm(_agent_prompt(host, target_url, catalog, ran, findings, has_cookie=bool(cookie)))
        except Exception:
            # LLM không dùng được -> chuyển sang pipeline cho phần còn lại.
            pipe = run_pipeline(target, url=target_url, cookie=cookie,
                                client=client, on_step=on_step)
            # gộp các bước pipeline chưa chạy
            for st in pipe["steps"]:
                if st["tool"] not in ran:
                    steps.append(st); findings.extend(st["findings"]); ran.append(st["tool"])
            return {"ok": True, "lab": True, "mode": "agent+fallback",
                    "target": host, "url": target_url, "services": services,
                    "steps": steps, "findings": findings,
                    "summary": _summary(findings, len(steps))}

        if pick.get("done"):
            break
        tool = pick.get("tool")
        if tool not in valid or tool in ran:
            continue
        kw = _auto_kwargs(reg.tools[tool]["params"], host, target_url, cookie)
        _record(tool, reg.call(tool, **kw))

    return {"ok": True, "lab": True, "mode": "agent",
            "target": host, "url": target_url, "services": services,
            "steps": steps, "findings": findings,
            "summary": _summary(findings, len(steps))}
