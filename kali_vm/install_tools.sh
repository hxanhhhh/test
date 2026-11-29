#!/bin/bash
# ============================================================
# Cài đặt ĐẦY ĐỦ 11+ tool bảo mật trên Kali VM
# Chạy: sudo bash install_tools.sh
# ============================================================
set -e

echo "╔══════════════════════════════════════════════════════╗"
echo "║   CÀI ĐẶT TOOL BẢO MẬT CHO KALI VM               ║"
echo "╚══════════════════════════════════════════════════════╝"

# --- 1. Cập nhật hệ thống ---
echo ""
echo "==> [1/8] Cập nhật apt..."
apt-get update -qq

# --- 2. Tool có sẵn trong repo Kali (apt) ---
echo ""
echo "==> [2/8] Cài tool từ apt (nmap, nikto, sqlmap, whatweb, sslscan, hydra, gobuster, ffuf, wpscan)..."
apt-get install -y -qq \
    nmap \
    nikto \
    sqlmap \
    whatweb \
    sslscan \
    hydra \
    gobuster \
    ffuf \
    wpscan \
    curl \
    git \
    golang-go \
    python3-pip \
    unzip \
    2>/dev/null

# --- 3. Nuclei (ProjectDiscovery) ---
echo ""
echo "==> [3/8] Cài nuclei (vuln scanner)..."
if ! command -v nuclei &>/dev/null; then
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest 2>/dev/null \
        || {
            echo "    Tải binary nuclei..."
            ARCH=$(uname -m)
            if [ "$ARCH" = "x86_64" ]; then ARCH="amd64"; fi
            curl -sL "https://github.com/projectdiscovery/nuclei/releases/latest/download/nuclei_$(curl -s https://api.github.com/repos/projectdiscovery/nuclei/releases/latest | grep tag_name | cut -d'"' -f4 | tr -d v)_linux_${ARCH}.zip" -o /tmp/nuclei.zip
            unzip -o /tmp/nuclei.zip -d /usr/local/bin/ nuclei
            chmod +x /usr/local/bin/nuclei
            rm -f /tmp/nuclei.zip
        }
    echo "    Tải nuclei templates..."
    nuclei -update-templates 2>/dev/null || true
else
    echo "    nuclei đã có: $(nuclei -version 2>&1 | head -1)"
fi

# --- 4. Dalfox (XSS scanner) ---
echo ""
echo "==> [4/8] Cài dalfox (XSS scanner)..."
if ! command -v dalfox &>/dev/null; then
    go install github.com/hahwul/dalfox/v2@latest 2>/dev/null \
        || {
            echo "    Tải binary dalfox..."
            ARCH=$(uname -m)
            if [ "$ARCH" = "x86_64" ]; then ARCH="amd64"; fi
            curl -sL "https://github.com/hahwul/dalfox/releases/latest/download/dalfox_$(curl -s https://api.github.com/repos/hahwul/dalfox/releases/latest | grep tag_name | cut -d'"' -f4 | tr -d v)_linux_${ARCH}.tar.gz" -o /tmp/dalfox.tar.gz
            tar xzf /tmp/dalfox.tar.gz -C /usr/local/bin/ dalfox 2>/dev/null || tar xzf /tmp/dalfox.tar.gz -C /tmp/ && cp /tmp/dalfox /usr/local/bin/
            chmod +x /usr/local/bin/dalfox
            rm -f /tmp/dalfox.tar.gz
        }
else
    echo "    dalfox đã có: $(dalfox version 2>&1 | head -1)"
fi

# --- 5. Katana (web crawler - ProjectDiscovery) ---
echo ""
echo "==> [5/8] Cài katana (web crawler)..."
if ! command -v katana &>/dev/null; then
    go install github.com/projectdiscovery/katana/cmd/katana@latest 2>/dev/null \
        || {
            echo "    Tải binary katana..."
            ARCH=$(uname -m)
            if [ "$ARCH" = "x86_64" ]; then ARCH="amd64"; fi
            curl -sL "https://github.com/projectdiscovery/katana/releases/latest/download/katana_$(curl -s https://api.github.com/repos/projectdiscovery/katana/releases/latest | grep tag_name | cut -d'"' -f4 | tr -d v)_linux_${ARCH}.zip" -o /tmp/katana.zip
            unzip -o /tmp/katana.zip -d /usr/local/bin/ katana
            chmod +x /usr/local/bin/katana
            rm -f /tmp/katana.zip
        }
else
    echo "    katana đã có: $(katana -version 2>&1 | head -1)"
fi

# --- 6. Hakrawler (web crawler) ---
echo ""
echo "==> [6/8] Cài hakrawler (web crawler)..."
if ! command -v hakrawler &>/dev/null; then
    go install github.com/hakluke/hakrawler@latest 2>/dev/null \
        || echo "    ⚠ Không cài được hakrawler (cần Go). Pipeline vẫn hoạt động với gobuster+ffuf."
else
    echo "    hakrawler đã có"
fi

# --- 7. Arjun (parameter discovery) ---
echo ""
echo "==> [7/8] Cài arjun (parameter discovery)..."
if ! command -v arjun &>/dev/null; then
    pip3 install arjun --break-system-packages 2>/dev/null || pip3 install arjun
else
    echo "    arjun đã có: $(arjun --version 2>&1 | head -1)"
fi

# --- 8. Wordlists ---
echo ""
echo "==> [8/8] Kiểm tra wordlists..."
if [ ! -f /usr/share/wordlists/dirb/common.txt ]; then
    echo "    Cài wordlists..."
    apt-get install -y -qq wordlists seclists 2>/dev/null || true
fi
if [ -f /usr/share/wordlists/rockyou.txt.gz ]; then
    echo "    Giải nén rockyou.txt..."
    gzip -d /usr/share/wordlists/rockyou.txt.gz 2>/dev/null || true
fi
echo "    Wordlists OK"

# --- Thêm Go bin vào PATH ---
echo ""
export GOPATH="${GOPATH:-$HOME/go}"
if ! echo "$PATH" | grep -q "$GOPATH/bin"; then
    echo "export PATH=\$PATH:$GOPATH/bin" >> ~/.bashrc
    export PATH="$PATH:$GOPATH/bin"
fi

# --- Symlink Go binaries vào /usr/local/bin ---
for bin in nuclei dalfox katana hakrawler; do
    if [ -f "$GOPATH/bin/$bin" ] && [ ! -f "/usr/local/bin/$bin" ]; then
        ln -sf "$GOPATH/bin/$bin" /usr/local/bin/
    fi
done

# --- Flask cho MCP server ---
pip3 install flask --break-system-packages 2>/dev/null || pip3 install flask

# --- Kiểm tra ---
echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║   KẾT QUẢ CÀI ĐẶT                                 ║"
echo "╠══════════════════════════════════════════════════════╣"
TOOLS=(nmap nikto sqlmap whatweb sslscan hydra gobuster ffuf wpscan nuclei dalfox katana hakrawler arjun)
OK=0; FAIL=0
for t in "${TOOLS[@]}"; do
    if command -v "$t" &>/dev/null; then
        printf "║  ✅ %-12s — có sẵn                          ║\n" "$t"
        ((OK++))
    else
        printf "║  ❌ %-12s — CHƯA CÀI ĐƯỢC                   ║\n" "$t"
        ((FAIL++))
    fi
done
echo "╠══════════════════════════════════════════════════════╣"
printf "║  Tổng: %d/%d tool sẵn sàng                          ║\n" "$OK" "${#TOOLS[@]}"
echo "╚══════════════════════════════════════════════════════╝"
echo ""
echo "Tiếp theo: bash ~/setup.sh   (khởi động Flask MCP server)"
