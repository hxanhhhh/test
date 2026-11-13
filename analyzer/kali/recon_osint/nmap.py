import shlex
from io import BytesIO

from analyzer.kali.base import guard, blocked, finding, target_host

try:
    from analyzer.parse_nmap import parse_nmap_xml
except Exception:  # pragma: no cover
    parse_nmap_xml = None


def register(reg, client):
    @reg.tool(name="nmap", title="Nmap – recon cổng/dịch vụ", category="recon_osint",
              description="Quét cổng + dịch vụ (-sV -sC) trên dải rộng. Kết quả XML đẩy vào RAG-CVE.",
              params=["target"])
    def nmap(target, ports="1-10000", full=False, scripts=False):
        if not guard(target):
            return blocked("nmap", target)
        host = target_host(target)
        # --version-all: nhận diện phiên bản tối đa (phục vụ đối chiếu CVE).
        # Dải cổng rộng để bắt app lab cổng cao (3000 Juice, 4280 DVWA, 8080…).
        # scripts=True thêm -sC (NSE) — MẶC ĐỊNH TẮT vì một số bản nmap crash khi -sC.
        scope = "-p-" if full else f"-p {shlex.quote(str(ports))}"
        sc = "-sC " if scripts else ""
        # -n: TẮT phân giải DNS — một số bản nmap (massdns) crash khi reverse-DNS.
        cmd = (f"nmap -sV --version-all -n {sc}-Pn -T4 {scope} "
               f"-oX - {shlex.quote(host)}")
        res = client.run(cmd, timeout=900)
        stdout = res.get("stdout", "") or ""
        services, findings = [], []
        if parse_nmap_xml and "<nmaprun" in stdout:
            try:
                for h in parse_nmap_xml(BytesIO(stdout.encode("utf-8", "ignore"))):
                    for s in h.get("services", []):
                        services.append({**s, "ip": h["ip"]})
                        findings.append(finding("nmap", "Info",
                            f"Dịch vụ mở {s['port']}/{s['protocol']} {s.get('name','')}",
                            f"{h['ip']}:{s['port']} {s.get('product','')} {s.get('version','')}".strip(),
                            "Đối chiếu phiên bản với CVE (RAG); tắt dịch vụ không cần thiết."))
            except Exception:
                pass
        if not findings and stdout:
            findings.append(finding("nmap", "Info", "Kết quả nmap", stdout[:300], "Xem output nmap."))
        return {"ok": res.get("success", False), "tool": "nmap", "command": cmd,
                "services": services, "findings": findings,
                "xml": stdout, "raw": stdout[:4000]}
