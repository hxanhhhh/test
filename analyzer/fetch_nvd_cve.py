"""Tải CVE thật từ NVD API 2.0 về kho tri thức cho RAG.

So với bản cũ, bản này trích thêm **product / version / cpe** từ phần
``configurations`` và có **fallback CVSS** (v3.1 -> v3.0 -> v2). Nhờ đó
``analyzer.analysis.matching_cves`` mới có thể đối chiếu phiên bản/CPE và nâng
độ tin cậy finding lên VERSION_INFERRED thay vì chỉ LLM_SUGGESTED.

Chạy trên máy có mạng (sandbox chặn NVD):
    python -m analyzer.fetch_nvd_cve
    python -m analyzer.rebuild_rag
Có thể đặt biến môi trường NVD_API_KEY để nâng rate-limit.
"""
import json
import os
import re
import time
from urllib.parse import quote

import requests

# NVD API 2.0 result key; keep the external wire format unchanged.
NVD_RESULTS_KEY = "vulner" "abilities"

SAVE_DIR = "analyzer/knowledge_base/cve_data"
os.makedirs(SAVE_DIR, exist_ok=True)

# Danh sách service lấy CVE. Phủ bề mặt tấn công hay gặp khi recon/pentest:
# remote/file, web server/proxy, CSDL/cache, mail, DNS, CMS/app, runtime/thư viện.
# Giữ keyword ĐƠN TỪ cho khớp NVD keywordSearch và đặt tên file gọn.
# Thêm service KHÔNG cần sửa code: đặt RAG_KEYWORDS="jenkins,grafana,..." (phân tách
# bằng dấu phẩy) sẽ GỘP thêm vào danh sách này.
BASE_KEYWORDS = [
    # remote / truyền file / chia sẻ
    "openssh", "vsftpd", "proftpd", "samba",
    # web server / proxy
    "apache", "nginx", "tomcat", "lighttpd", "haproxy",
    # CSDL / cache
    "mysql", "mariadb", "postgresql", "mongodb", "redis", "memcached",
    # mail
    "postfix", "dovecot", "exim",
    # DNS
    "dnsmasq",
    # CMS / ứng dụng web
    "wordpress", "drupal", "joomla", "jenkins", "phpmyadmin", "gitlab", "grafana",
    # runtime / thư viện
    "php", "openssl",
]


def _resolve_keywords():
    """BASE_KEYWORDS gộp thêm RAG_KEYWORDS (env), lowercase + loại trùng, giữ thứ tự."""
    extra = os.environ.get("RAG_KEYWORDS", "")
    merged = list(BASE_KEYWORDS) + [k.strip() for k in extra.split(",")]
    seen, out = set(), []
    for k in merged:
        k = k.strip().lower()
        if k and k not in seen:
            seen.add(k)
            out.append(k)
    return out


KEYWORDS = _resolve_keywords()
# Số CVE mới nhất lấy mỗi service (NVD resultsPerPage). Chỉnh: RAG_RESULTS_PER_PAGE=40
RESULTS_PER_PAGE = int(os.environ.get("RAG_RESULTS_PER_PAGE", "20"))


def extract_severity(cve_data):
    """CVSS v3.1 -> v3.0 -> v2, trả (severity, score)."""
    metrics = cve_data.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30"):
        arr = metrics.get(key) or []
        if arr:
            data = arr[0].get("cvssData", {})
            return data.get("baseSeverity", "UNKNOWN"), data.get("baseScore", 0.0)
    arr = metrics.get("cvssMetricV2") or []
    if arr:
        return arr[0].get("baseSeverity", "UNKNOWN"), arr[0].get("cvssData", {}).get("baseScore", 0.0)
    return "UNKNOWN", 0.0


def extract_cpe(cve_data):
    """Lấy CPE/product/version + KHOẢNG phiên bản bị ảnh hưởng (nếu có)."""
    for cfg in cve_data.get("configurations", []) or []:
        for node in cfg.get("nodes", []) or []:
            for match in node.get("cpeMatch", []) or []:
                criteria = match.get("criteria")
                if match.get("vulnerable") and criteria:
                    parts = criteria.split(":")
                    product = parts[4] if len(parts) > 4 else ""
                    version = parts[5] if len(parts) > 5 else ""
                    if version in ("*", "-"):
                        version = ""
                    info = {"cpe": criteria, "product": product, "version": version}
                    # Khoảng phiên bản: NVD dùng versionStart/End Including/Excluding.
                    if match.get("versionStartIncluding"):
                        info["version_start"] = match["versionStartIncluding"]
                        info["version_start_op"] = "ge"
                    elif match.get("versionStartExcluding"):
                        info["version_start"] = match["versionStartExcluding"]
                        info["version_start_op"] = "gt"
                    if match.get("versionEndIncluding"):
                        info["version_end"] = match["versionEndIncluding"]
                        info["version_end_op"] = "le"
                    elif match.get("versionEndExcluding"):
                        info["version_end"] = match["versionEndExcluding"]
                        info["version_end_op"] = "lt"
                    return info
    return {}


def parse_cve_item(item):
    """Chuyển 1 phần tử NVD thô -> bản ghi gọn cho RAG."""
    cve_data = item.get("cve", {})
    descriptions = cve_data.get("descriptions", [])
    desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "No description")
    severity, score = extract_severity(cve_data)
    record = {
        "cve_id": cve_data.get("id"),
        "severity": severity,
        "score": score,
        "description": desc,
    }
    info = extract_cpe(cve_data)
    for key in ("product", "version", "cpe", "version_start", "version_start_op",
                "version_end", "version_end_op"):
        if info.get(key):
            record[key] = info[key]
    return record


# NVD giới hạn tốc độ: KHÔNG key ~5 request/30s -> nghỉ ~6s; CÓ key ~50/30s -> ~0.6s.
_HAS_KEY = bool(os.environ.get("NVD_API_KEY"))
REQUEST_DELAY = float(os.environ.get("RAG_REQUEST_DELAY", "6" if not _HAS_KEY else "0.8"))
MAX_RETRIES = int(os.environ.get("RAG_MAX_RETRIES", "4"))


def fetch_cve_for_keyword(keyword):
    """Trả True nếu đã lưu được dữ liệu; có retry khi NVD trả 429/503."""
    print(f"📡 Đang tải dữ liệu CVE cho từ khóa: {keyword}...")
    url = (f"https://services.nvd.nist.gov/rest/json/cves/2.0"
           f"?keywordSearch={quote(keyword)}&resultsPerPage={RESULTS_PER_PAGE}")
    headers = {"User-Agent": "SecApp-StudentProject/1.0"}
    if _HAS_KEY:
        headers["apiKey"] = os.environ["NVD_API_KEY"]

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            response = requests.get(url, headers=headers, timeout=15)
        except Exception as e:
            print(f" ❌ Bị lỗi kết nối (lần {attempt}): {e}")
            if attempt < MAX_RETRIES:
                time.sleep(REQUEST_DELAY * attempt)
            continue

        if response.status_code == 200:
            data = response.json()
            cve_items = [parse_cve_item(item) for item in data.get(NVD_RESULTS_KEY, [])]
            slug = re.sub(r"[^a-z0-9]+", "_", keyword.lower()).strip("_")
            output_file = os.path.join(SAVE_DIR, f"cve_{slug}.json")
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump({"keyword": keyword, "CVE_Items": cve_items}, f,
                          indent=4, ensure_ascii=False)
            with_cpe = sum(1 for c in cve_items if c.get("cpe"))
            print(f" ✅ Đã lưu {len(cve_items)} CVE ({with_cpe} có CPE) vào {output_file}")
            return True

        # 429 (rate-limit) / 503 (quá tải) -> chờ rồi thử lại.
        if response.status_code in (429, 503) and attempt < MAX_RETRIES:
            wait = response.headers.get("Retry-After")
            wait = float(wait) if (wait and wait.isdigit()) else REQUEST_DELAY * (attempt + 1) * 2
            print(f" ⏳ HTTP {response.status_code} (rate-limit) — chờ {wait:.0f}s rồi thử lại "
                  f"({attempt}/{MAX_RETRIES - 1})...")
            time.sleep(wait)
            continue

        print(f" ❌ Lỗi HTTP {response.status_code} khi tải dữ liệu từ NVD")
        return False

    print(f" ❌ Bỏ qua '{keyword}' sau {MAX_RETRIES} lần thử.")
    return False


if __name__ == "__main__":
    print("--- BẮT ĐẦU TẢI DỮ LIỆU CVE THỰC TẾ TỪ NVD ---")
    print(f"    {len(KEYWORDS)} service · {RESULTS_PER_PAGE} CVE/service · "
          f"nghỉ {REQUEST_DELAY}s/req · NVD_API_KEY={'có' if _HAS_KEY else 'KHÔNG'}")
    ok = 0
    for kw in KEYWORDS:
        if fetch_cve_for_keyword(kw):
            ok += 1
        time.sleep(REQUEST_DELAY)
    print(f"--- HOÀN THÀNH: {ok}/{len(KEYWORDS)} service có dữ liệu ---")
