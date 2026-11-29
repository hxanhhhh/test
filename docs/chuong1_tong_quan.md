# CHƯƠNG 1: TỔNG QUAN VỀ ĐỒ ÁN

## 1.1. Đặt vấn đề

### 1.1.1. Bối cảnh an ninh mạng và ứng dụng web

Trong kỷ nguyên chuyển đổi số toàn cầu, ứng dụng web đã trở thành nền tảng cốt lõi của hầu hết mọi hoạt động kinh doanh, dịch vụ công và giao tiếp xã hội. Từ thương mại điện tử, ngân hàng trực tuyến, quản lý doanh nghiệp cho đến giáo dục và y tế, các tổ chức ngày càng phụ thuộc vào hệ thống web để vận hành và phục vụ khách hàng. Theo thống kê của Statista, tính đến năm 2025, có hơn 1,1 tỷ website đang hoạt động trên toàn cầu, trong đó hàng triệu ứng dụng web xử lý dữ liệu nhạy cảm hàng ngày.

Song hành với sự bùng nổ của ứng dụng web, các mối đe dọa an ninh mạng cũng gia tăng với tốc độ chưa từng có. Báo cáo của IBM Security năm 2024 cho thấy chi phí trung bình của một vụ rò rỉ dữ liệu đã đạt 4,88 triệu USD — mức cao nhất trong lịch sử. Báo cáo của Verizon DBIR (Data Breach Investigations Report) 2024 chỉ ra rằng ứng dụng web là vector tấn công phổ biến nhất, chiếm hơn 60% các vụ vi phạm dữ liệu. Các cuộc tấn công qua lỗ hổng web không chỉ gây thiệt hại tài chính mà còn ảnh hưởng nghiêm trọng đến uy tín và sự tin tưởng của khách hàng.

Tại Việt Nam, tình hình an ninh mạng cũng diễn biến phức tạp. Theo Cục An toàn thông tin (Bộ Thông tin và Truyền thông), trong năm 2024, Việt Nam ghi nhận hàng nghìn cuộc tấn công mạng nhắm vào các hệ thống thông tin trong nước, trong đó nhiều vụ khai thác lỗ hổng ứng dụng web. Luật An ninh mạng 2018 và các quy định về bảo vệ dữ liệu cá nhân (Nghị định 13/2023/NĐ-CP) đặt ra yêu cầu ngày càng cao về đảm bảo an toàn thông tin cho các hệ thống web, đặc biệt là các hệ thống xử lý dữ liệu cá nhân.

### 1.1.2. Các lỗ hổng bảo mật web phổ biến

Tổ chức OWASP (Open Worldwide Application Security Project) định kỳ công bố danh sách OWASP Top 10 — mười loại lỗ hổng bảo mật ứng dụng web phổ biến và nguy hiểm nhất. Phiên bản OWASP Top 10:2021 bao gồm:

1. **A01:2021 — Broken Access Control** (Kiểm soát truy cập hỏng): Cho phép người dùng vượt qua giới hạn quyền, truy cập dữ liệu hoặc chức năng không được phép.
2. **A02:2021 — Cryptographic Failures** (Lỗi mật mã): Bảo vệ dữ liệu nhạy cảm không đầy đủ, sử dụng thuật toán mã hóa yếu hoặc quản lý khóa không an toàn.
3. **A03:2021 — Injection** (Chèn mã): Bao gồm SQL Injection, NoSQL Injection, OS Command Injection, LDAP Injection — kẻ tấn công chèn mã độc qua dữ liệu đầu vào không được kiểm tra.
4. **A04:2021 — Insecure Design** (Thiết kế không an toàn): Lỗ hổng xuất phát từ thiết kế hệ thống, không thể khắc phục chỉ bằng cài đặt.
5. **A05:2021 — Security Misconfiguration** (Cấu hình sai bảo mật): Thiếu cứng hóa (hardening), thiếu header bảo mật, bật chế độ debug trong production, sử dụng cấu hình mặc định.
6. **A06:2021 — Vulnerable and Outdated Components** (Thành phần có lỗ hổng và lỗi thời): Sử dụng thư viện, framework hoặc phần mềm có lỗ hổng đã biết (CVE) mà không cập nhật.
7. **A07:2021 — Identification and Authentication Failures** (Lỗi xác thực): Cho phép brute-force, session hijacking, hoặc bỏ qua xác thực.
8. **A08:2021 — Software and Data Integrity Failures** (Lỗi toàn vẹn phần mềm và dữ liệu): Liên quan đến CI/CD pipeline không an toàn, cập nhật phần mềm không kiểm chứng.
9. **A09:2021 — Security Logging and Monitoring Failures** (Lỗi ghi log và giám sát): Không phát hiện, ghi nhận hoặc cảnh báo kịp thời các hoạt động bất thường.
10. **A10:2021 — Server-Side Request Forgery (SSRF)**: Kẻ tấn công lợi dụng server gửi request tới tài nguyên nội bộ không mong muốn.

Trong số các lỗ hổng trên, SQL Injection (thuộc A03) và Cross-Site Scripting — XSS (thuộc A03 và A07 của các phiên bản trước) vẫn là hai loại tấn công phổ biến nhất và gây thiệt hại lớn nhất cho ứng dụng web. SQL Injection cho phép kẻ tấn công can thiệp vào truy vấn cơ sở dữ liệu, có thể đọc, sửa, xóa dữ liệu hoặc thậm chí chiếm quyền điều khiển máy chủ. XSS cho phép chèn mã JavaScript độc hại vào trang web, đánh cắp cookie phiên, chuyển hướng người dùng, hoặc thực hiện hành động thay mặt nạn nhân. Đây cũng chính là hai loại lỗ hổng mà đồ án tập trung phát hiện trong quá trình quét chủ động.

### 1.1.3. Thực trạng kiểm thử bảo mật web

Quy trình kiểm thử bảo mật web (web application penetration testing) truyền thống thường được thực hiện bởi chuyên gia an ninh mạng (pentester) và bao gồm nhiều giai đoạn. Giai đoạn đầu tiên là **trinh sát (Reconnaissance)** — thu thập thông tin về mục tiêu như địa chỉ IP, cổng mở, dịch vụ đang chạy, phiên bản phần mềm, DNS, subdomain và công nghệ web sử dụng, thường dùng các công cụ Nmap, Whois, WhatWeb, Wappalyzer. Tiếp theo là **khám phá bề mặt tấn công (Attack Surface Discovery)** — dò tìm các URL, endpoint, tham số, form, API trên ứng dụng web bằng Katana, Hakrawler, Arjun, LinkFinder, Waybackurls. Giai đoạn **quét lỗ hổng (Vulnerability Scanning)** sử dụng scanner tự động như Nuclei, Nikto, WPScan để phát hiện các lỗ hổng đã biết. Sau đó là giai đoạn **khai thác (Exploitation)** — xác nhận lỗ hổng bằng cách khai thác thực tế trong phạm vi được phép, sử dụng SQLMap cho SQL Injection, Dalfox/XSSer cho XSS, Commix cho Command Injection. Cuối cùng là giai đoạn **phân tích và báo cáo** — tổng hợp kết quả, đánh giá mức độ nghiêm trọng, đối chiếu CVE và đưa ra khuyến nghị khắc phục.

Mỗi giai đoạn đòi hỏi sử dụng nhiều công cụ khác nhau, phân tích kết quả đầu ra dạng text/XML/JSON, và đưa ra quyết định dựa trên kinh nghiệm. Quy trình này có một số hạn chế rõ ràng. Thứ nhất, **tốn thời gian** — một lần pentest đầy đủ có thể mất từ vài ngày đến vài tuần tùy quy mô hệ thống. Thứ hai, **phụ thuộc chuyên gia** — đòi hỏi người thực hiện có kiến thức sâu về cả công cụ lẫn kỹ thuật tấn công/phòng thủ. Thứ ba, **dễ bỏ sót** — khi số lượng mục tiêu (host, cổng, endpoint) lớn, việc kiểm tra thủ công dễ bỏ sót các dịch vụ hoặc tham số. Thứ tư, **khó lặp lại** — kết quả phụ thuộc vào kỹ năng và phương pháp của từng pentester, khó chuẩn hóa và so sánh giữa các lần kiểm thử. Cuối cùng, **thiếu kết nối giữa các công cụ** — mỗi công cụ hoạt động độc lập, kết quả của công cụ trước không tự động làm đầu vào cho công cụ sau.

### 1.1.4. Xu hướng ứng dụng AI trong kiểm thử bảo mật

Sự phát triển vượt bậc của trí tuệ nhân tạo (AI), đặc biệt là các mô hình ngôn ngữ lớn (Large Language Models — LLM) như GPT, Claude, Llama, Qwen, đã mở ra hướng tiếp cận mới cho bài toán tự động hóa kiểm thử bảo mật. Các LLM có khả năng **hiểu ngữ cảnh** — phân tích kết quả quét, nhận diện dịch vụ, hiểu ý nghĩa của phiên bản phần mềm và mối liên hệ với lỗ hổng đã biết. LLM cũng có khả năng **ra quyết định** — dựa trên kết quả trinh sát, LLM có thể chọn công cụ tiếp theo phù hợp nhất (ví dụ: thấy WordPress thì chạy WPScan, thấy URL có tham số thì chạy SQLMap). Ngoài ra, LLM có thể **tổng hợp và giải thích** kết quả — sinh báo cáo đánh giá rủi ro bằng ngôn ngữ tự nhiên kèm khuyến nghị khắc phục có căn cứ, đồng thời **tương tác với giao diện web** thông qua các tool trình duyệt — điều khiển trang web giống người dùng thật: điền form, bấm nút, đăng nhập, kiểm tra kết quả.

Tuy nhiên, LLM cũng có hạn chế quan trọng: **ảo giác (hallucination)**. Khi được hỏi về lỗ hổng CVE, LLM có thể bịa ra mã CVE không tồn tại hoặc gán sai CVE cho dịch vụ. Đây là vấn đề nghiêm trọng trong lĩnh vực an toàn thông tin, nơi độ chính xác là yêu cầu bắt buộc. Giải pháp cho vấn đề này là kỹ thuật RAG (Retrieval-Augmented Generation) — bổ sung cho LLM một kho tri thức thực tế để tra cứu trước khi trả lời, kết hợp với cơ chế kiểm chứng (grounded verification) để loại bỏ thông tin bịa đặt.

### 1.1.5. Giao thức MCP và mô hình AI Agent

Giao thức MCP (Model Context Protocol) là một chuẩn giao tiếp mở do Anthropic đề xuất, cho phép các mô hình AI tương tác với công cụ bên ngoài thông qua giao diện chuẩn hóa. Thay vì mỗi ứng dụng phải tự xây dựng cách kết nối riêng với LLM, MCP định nghĩa một giao thức chung gồm ba thành phần chính: **Tool** là hành động mà AI có thể gọi (ví dụ: navigate, click, fill, screenshot); **Resource** là dữ liệu mà AI có thể đọc (ví dụ: nội dung trang web, danh sách phần tử); và **Prompt** là ngữ cảnh và chỉ dẫn cho AI.

Mô hình AI Agent là kiến trúc trong đó LLM không chỉ trả lời câu hỏi mà còn **chủ động hành động**: quan sát môi trường, lập kế hoạch, thực thi hành động qua tool, quan sát kết quả, và lặp lại cho đến khi đạt mục tiêu. Trong đồ án này, AI Agent thực hiện vòng lặp:

```
Quan sát (inspect_page) → LLM suy luận (chọn hành động) → Thực thi (click/fill/navigate) 
→ Chụp bằng chứng (screenshot) → Kiểm chứng kết quả → Lặp lại hoặc kết thúc
```

Kết hợp MCP và AI Agent cho phép xây dựng hệ thống kiểm thử web tự động, trong đó AI có khả năng tương tác với trang web giống người dùng thật, đồng thời sử dụng các công cụ bảo mật chuyên dụng để phân tích và phát hiện lỗ hổng.

### 1.1.6. Phát biểu bài toán

Từ những phân tích trên, đồ án đặt ra bài toán: **Xây dựng một hệ thống kiểm thử web tự động tích hợp AI Agent và giao thức MCP**, có khả năng thực hiện kiểm thử chức năng web tự động (đăng nhập, điền form, điều hướng) bằng AI Agent điều khiển trình duyệt; thực hiện kiểm thử bảo mật đa tầng gồm trinh sát thụ động, quét chủ động benign, và tích hợp 60+ công cụ Kali Linux thật; đối chiếu kết quả với kho tri thức CVE thực tế qua hệ thống RAG với cơ chế chống bịa CVE; tổng hợp và trình bày kết quả trên giao diện web tập trung kèm khuyến nghị phòng thủ; đồng thời đảm bảo an toàn — chỉ hoạt động trong môi trường lab được phép, không khai thác lỗ hổng.

## 1.2. Mục tiêu đồ án

### 1.2.1. Mục tiêu tổng quát

Thiết kế và xây dựng một hệ thống kiểm thử web tự động sử dụng AI Agent kết hợp giao thức MCP (Model Context Protocol), cho phép thực hiện kiểm thử chức năng và kiểm thử bảo mật trên các ứng dụng web trong môi trường lab được phép. Hệ thống sử dụng mô hình ngôn ngữ lớn (LLM) chạy cục bộ qua Ollama, kho tri thức CVE thực tế qua hệ thống RAG (ChromaDB), và hệ sinh thái công cụ bảo mật Kali Linux.

### 1.2.2. Mục tiêu cụ thể

**Mục tiêu 1 — Kiểm thử chức năng tự động bằng AI Agent**

Xây dựng tác tử thông minh (AI Agent) có khả năng nhận đầu vào là URL mục tiêu và mô tả yêu cầu kiểm thử bằng ngôn ngữ tự nhiên (tiếng Việt), tự động mở trang web, phân tích cấu trúc DOM và nhận diện các phần tử tương tác (textbox, button, link, combobox, checkbox). Agent lập kế hoạch và thực hiện các bước kiểm thử như điền dữ liệu vào form, bấm nút submit, điều hướng giữa các trang, đồng thời xử lý được các luồng phức tạp như đăng nhập nhiều bước, form có nhiều trường, và trang có chuyển hướng (redirect).

Điểm đặc biệt của agent là khả năng tự kiểm chứng kết quả dựa trên nội dung thực tế của trang (kiểm tra tiêu đề, nội dung body) thay vì chỉ dựa vào nhận định chủ quan của LLM. Agent chụp ảnh bằng chứng (screenshot) tại mỗi bước và lưu kết quả vào cơ sở dữ liệu, đồng thời có cơ chế chống lặp hành động, chống bỏ cuộc sớm, và tự sửa lỗi khi LLM 7B đánh giá sai (self-verdict correction).

Agent giao tiếp với trình duyệt Chromium thông qua 7 tool MCP: `navigate`, `inspect_page`, `click`, `fill`, `get_text`, `get_current_url`, `screenshot`. Mỗi tool được giới hạn phạm vi (scope) theo danh sách host cho phép, che mật khẩu trong kết quả trả về, và theo dõi redirect an toàn.

**Mục tiêu 2 — Kiểm thử bảo mật đa tầng**

Hệ thống cung cấp ba tầng kiểm thử bảo mật với mức độ can thiệp tăng dần:

*Tầng 1 — Trinh sát thụ động (Passive Reconnaissance)*: Tầng này kiểm tra sự hiện diện của 5 HTTP security header quan trọng (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`), phân tích thuộc tính bảo mật của cookie phiên (`Secure`, `HttpOnly`, `SameSite`), kiểm tra cấu hình TLS gồm phiên bản giao thức (phát hiện SSLv3/TLS 1.0/1.1 yếu) và tình trạng chứng chỉ (hết hạn, sắp hết hạn, không hợp lệ), cũng như kiểm tra `robots.txt` để phát hiện lộ đường dẫn quản trị nhạy cảm. Mỗi phát hiện được đối chiếu với kho tri thức RAG để gợi ý khắc phục cụ thể. Toàn bộ quá trình chỉ đọc (read-only), không gửi bất kỳ payload tấn công nào.

*Tầng 2 — Quét chủ động benign (Active Scanning)*: Tầng này phát hiện dấu hiệu Reflected XSS bằng cách chèn chuỗi đánh dấu ngẫu nhiên kèm ký tự đặc biệt (`<`, `>`, `"`, `'`) rồi kiểm tra xem chuỗi có bị phản chiếu nguyên văn trong phản hồi HTML hay không. Đồng thời phát hiện dấu hiệu SQL Injection error-based bằng cách chèn một dấu nháy đơn (`'`) vào tham số và kiểm tra phản hồi có chứa thông báo lỗi SQL của MySQL, PostgreSQL, SQLite, MSSQL hay Oracle hay không. Hệ thống cũng tự dò các endpoint có tham số trên trang (link `?param=value` và form GET). **Giới hạn an toàn bắt buộc**: chỉ chấp nhận host nội bộ (loopback 127.0.0.1, localhost, hoặc IP private theo RFC 1918), mục tiêu công khai bị từ chối tuyệt đối, payload hoàn toàn benign (không phá hoại), chỉ dùng HTTP GET.

*Tầng 3 — Kiểm thử bằng công cụ Kali Linux thật*: Tầng này tích hợp hơn 60 công cụ bảo mật chạy trên máy ảo Kali Linux, chia thành 7 nhóm: Recon/OSINT, DNS & Web Discovery, SSL/TLS, Vuln Scanners, Passwords & Auth, Exploitation Frameworks, Web Crawling & Content. Hệ thống cung cấp pipeline tự động (cố định) theo trình tự: Nmap recon → nhận diện công nghệ (WhatWeb) → crawl & mining tham số (Katana, Hakrawler, Arjun) → quét lỗ hổng (Nuclei, Nikto) → khai thác (SQLMap, Dalfox). Song song đó, chế độ Agent cho phép LLM tự chọn công cụ tiếp theo dựa trên kết quả bước trước (ví dụ: thấy WordPress → chọn WPScan; thấy URL có tham số → chọn SQLMap); nếu LLM không khả dụng, hệ thống tự fallback về pipeline cố định. Tầng này cũng hỗ trợ kiểm thử vùng sau đăng nhập (authenticated scanning): Agent tự đăng nhập → lấy cookie phiên → truyền cookie cho SQLMap/Dalfox để quét trang cần xác thực.

**Mục tiêu 3 — Hệ thống RAG với CVE thực tế**

Xây dựng kho tri thức vector (ChromaDB) gồm hai collection: `collection_cve` chứa dữ liệu CVE và `collection_service_guide` chứa cẩm nang kiểm thử dịch vụ. Hệ thống tải dữ liệu CVE thật từ NVD API 2.0 cho 28+ loại dịch vụ phổ biến (OpenSSH, Apache, Nginx, MySQL, PostgreSQL, Redis, WordPress, PHP, OpenSSL...), trích xuất đầy đủ metadata gồm mã CVE, điểm CVSS (v3.1/v3.0/v2), mô tả, CPE (Common Platform Enumeration), product, version và khoảng phiên bản bị ảnh hưởng.

Việc đối chiếu CVE được thực hiện theo ba cách: (a) trùng CPE chính xác, (b) trùng product + version, (c) phiên bản quan sát nằm trong khoảng bị ảnh hưởng. Hệ thống có cơ chế chống bịa CVE (grounded verification) — chỉ giữ CVE mà LLM nêu nếu CVE đó thực sự xuất hiện trong tài liệu RAG đã truy hồi, CVE bịa sẽ bị loại bỏ tự động. Ngoài ra, hệ thống hỗ trợ cập nhật tự động qua script cron chạy hàng tuần để tải CVE mới từ NVD, có backup/rollback khi lỗi và khóa chống chạy chồng.

**Mục tiêu 4 — Giao diện quản lý tập trung**

Dashboard web Django với 3 tab chính phục vụ các nhu cầu khác nhau. Tab *Quản lý dự án* cho phép tạo/quản lý dự án kiểm thử, import kết quả Nmap XML, chạy recon tự động qua Kali, đánh giá rủi ro bằng AI (Ollama + RAG) và hỏi-đáp phòng thủ theo từng máy mục tiêu. Tab *Kiểm thử chức năng* cho phép nhập URL + mục tiêu bằng tiếng Việt, AI Agent tự thực hiện và hiển thị kết quả từng bước kèm ảnh chụp. Tab *Trinh sát & Bảo mật* cung cấp giao diện chạy trinh sát thụ động, quét chủ động và pipeline Kali đầy đủ.

Ngoài dashboard chính, hệ thống còn có trang chi tiết từng lần quét (scan detail) hiển thị danh sách máy mục tiêu, dịch vụ, phát hiện bảo mật theo mức độ nghiêm trọng; trang chi tiết từng phát hiện (finding detail) gồm bằng chứng, CVE liên quan, khuyến nghị và độ tin cậy; cùng API JSON cho tích hợp hoặc tự động hóa.

**Mục tiêu 5 — Đảm bảo an toàn và đạo đức**

Hệ thống được thiết kế với nguyên tắc an toàn xuyên suốt. Về **giới hạn phạm vi**, hàm `guard()` kiểm tra mọi mục tiêu trước khi quét — chỉ chấp nhận loopback (127.0.0.1, ::1), localhost, hoặc IP private (10.x, 172.16-31.x, 192.168.x), mục tiêu công khai bị từ chối ở mọi tầng. Về **giới hạn trình duyệt**, Browser MCP kiểm tra scope (host/CIDR) cho mọi request, chặn navigation ra ngoài phạm vi, và xử lý redirect an toàn (kiểm tra từng bước redirect). Về **payload**, quét chủ động chỉ dùng chuỗi đánh dấu ngẫu nhiên và một dấu nháy — không gửi câu lệnh phá hoại (DROP, UPDATE, DELETE), không stacked query. Quét chủ động yêu cầu tích checkbox xác nhận được phép trước khi chạy. Hệ thống chỉ báo cáo dấu hiệu lỗ hổng + bằng chứng + khuyến nghị phòng thủ, không thực hiện khai thác (exfiltrate dữ liệu, leo thang đặc quyền...). Mật khẩu trong kết quả inspect_page hiển thị `********`, không lộ giá trị thực.

## 1.3. Đối tượng và phạm vi nghiên cứu

### 1.3.1. Đối tượng nghiên cứu

Đồ án nghiên cứu và triển khai kiểm thử bảo mật ứng dụng web động (DAST — Dynamic Application Security Testing), phương pháp kiểm thử từ bên ngoài tương tác với ứng dụng đang chạy mà không cần truy cập mã nguồn (black-box testing). DAST mô phỏng hành vi kẻ tấn công: gửi request, phân tích response, chèn payload thử nghiệm vào các điểm đầu vào. Đồ án nghiên cứu cả DAST thụ động (quan sát phản hồi HTTP mà không thay đổi dữ liệu gửi đi) lẫn DAST chủ động (gửi payload kiểm thử benign rồi phân tích phản hồi). Hệ thống tích hợp hơn 60 công cụ trong hệ sinh thái Kali Linux, chia thành 7 nhóm chức năng:

| Nhóm | Công cụ tiêu biểu | Chức năng |
|---|---|---|
| Recon/OSINT | Nmap, Masscan, Rustscan, TheHarvester, Whois, Dig | Trinh sát mạng, quét cổng, thu thập thông tin |
| DNS & Web Discovery | Amass, Subfinder, DNSRecon, GoBuster, Dirsearch, FFuf, Feroxbuster | Dò subdomain, brute-force thư mục/file |
| SSL/TLS | SSLScan, SSLyze, TestSSL, Nmap SSL scripts | Kiểm tra cấu hình TLS, cipher suite |
| Vuln Scanners | Nuclei, Nikto, WPScan, Wapiti, Dalfox, Skipfish, JoomScan | Quét lỗ hổng web tự động |
| Passwords & Auth | Hydra, Medusa, John, CrackMapExec, Ncrack, Patator | Kiểm thử mật khẩu (brute-force, dictionary) |
| Exploitation | SQLMap, Commix, XSSer, NoSQLMap, Tplmap, SearchSploit | Khai thác lỗ hổng injection |
| Web Crawling | Katana, Hakrawler, Photon, Arjun, ParamSpider, LinkFinder, GetJS, Waybackurls, GAU | Thu thập URL, endpoint, tham số, JavaScript |

Về kiến trúc AI, đồ án nghiên cứu mô hình AI Agent — hệ thống trong đó LLM không chỉ sinh văn bản mà còn chủ động thực hiện hành động trong môi trường thông qua các tool, theo kiến trúc vòng lặp ReAct (Observe → Think → Act → Observe). Hai loại agent được triển khai: *Functional Agent* điều khiển trình duyệt qua 7 tool MCP để kiểm thử chức năng, và *Security Agent (Kali)* chọn công cụ bảo mật từ registry 60+ tool để kiểm thử bảo mật. Giao thức MCP (Model Context Protocol) — chuẩn giao tiếp mở cho phép AI model tương tác với hệ thống bên ngoài — được triển khai cho trình duyệt (`browser_tools`) với 7 tool chuẩn hóa, mỗi tool trả về JSON envelope thống nhất `{ok, data, error}`, có kiểm tra scope và xử lý lỗi nhất quán.

Hệ thống tri thức sử dụng kỹ thuật RAG (Retrieval-Augmented Generation) — kiến trúc kết hợp truy hồi thông tin với sinh văn bản, truy hồi tài liệu liên quan từ kho tri thức bên ngoài rồi đưa vào ngữ cảnh cho LLM tham khảo. Đồ án nghiên cứu RAG trong bối cảnh đặc thù: đối chiếu phiên bản dịch vụ với CVE, đòi hỏi truy hồi chính xác (exact matching) thay vì chỉ tương đồng ngữ nghĩa. Kho tri thức được lưu trữ trên ChromaDB — vector database mã nguồn mở, nhẹ, hỗ trợ persistent storage — với hai collection: `collection_cve` chứa dữ liệu CVE (metadata product/version/CPE/khoảng phiên bản) và `collection_service_guide` chứa cẩm nang kiểm thử dịch vụ.

Toàn bộ suy luận AI chạy cục bộ qua Ollama — nền tảng chạy LLM cục bộ (local inference) — đảm bảo dữ liệu kiểm thử không rời khỏi máy, không phụ thuộc dịch vụ đám mây, chi phí suy luận bằng 0. Các model sử dụng gồm Qwen2.5-Coder:3B (nhẹ, nhanh, cho Functional Agent) và Qwen2.5:7B-Instruct (cân bằng chất lượng/tốc độ, cho đánh giá rủi ro và Security Agent).

### 1.3.2. Phạm vi nghiên cứu

Hệ thống chỉ thực hiện kiểm thử trên môi trường lab nội bộ, cụ thể là **DVWA (Damn Vulnerable Web Application)** — ứng dụng web PHP/MySQL có chủ đích dễ tổn thương, cung cấp các bài lab cho SQL Injection, XSS, Command Injection, File Upload, CSRF, Brute Force với nhiều mức độ bảo mật (Low, Medium, High, Impossible), chạy qua Docker tại `http://127.0.0.1:4280/`; và **OWASP Juice Shop** — ứng dụng Node.js hiện đại mô phỏng cửa hàng trực tuyến với nhiều lỗ hổng OWASP Top 10 ẩn, chạy qua Docker tại `http://127.0.0.1:3000/`. Cả hai chạy hoàn toàn trong mạng localhost, không ảnh hưởng đến bất kỳ hệ thống bên ngoài nào.

Về mặt kỹ thuật, hệ thống tập trung vào kiểm thử hộp đen (black-box testing) ở tầng ứng dụng web, phát hiện các loại lỗ hổng: SQL Injection (error-based), Reflected XSS, thiếu HTTP security header, cookie flags không an toàn, TLS yếu/hết hạn, và dịch vụ có phiên bản tồn tại CVE. Phạm vi không bao gồm kiểm thử hộp trắng (source code review), kiểm thử mạng lớp dưới (layer 2-3), Social Engineering, kiểm thử phần cứng và mobile app. Toàn bộ hệ thống hoạt động trong mạng nội bộ (host-only network VirtualBox giữa máy chính và Kali VM), LLM chạy cục bộ qua Ollama, duy nhất kết nối ra internet là để tải dữ liệu CVE từ NVD API. Cơ sở dữ liệu gồm SQLite và ChromaDB đều lưu trữ cục bộ, triển khai đơn máy (single-machine deployment).

Hệ thống hướng đến sinh viên ngành An toàn thông tin và Công nghệ thông tin để thực hành kiểm thử bảo mật trong lab, nhà nghiên cứu muốn tìm hiểu ứng dụng AI Agent trong tự động hóa pentest, và chuyên viên an ninh mạng cần hỗ trợ trinh sát và đánh giá sơ bộ trước khi kiểm thử thủ công chuyên sâu.

## 1.4. Ý nghĩa khoa học và thực tiễn

### 1.4.1. Ý nghĩa khoa học

Đồ án đề xuất và triển khai kiến trúc AI Agent hai cấp cho kiểm thử bảo mật web. *Agent cấp 1 (Functional Agent)* điều khiển trình duyệt qua MCP, với đóng góp chính là cơ chế kiểm chứng khách quan (objective verification) thay vì chỉ dựa vào self-verdict của LLM, kèm cơ chế nâng self-verdict khi mô hình 7B đánh giá sai. *Agent cấp 2 (Kali Security Agent)* cho phép LLM chọn công cụ pentest theo ngữ cảnh (nhóm → tool) dựa trên kết quả bước trước, với kiến trúc agent-with-fallback — nếu LLM lỗi, tự chuyển sang pipeline cố định, đảm bảo kết quả luôn được trả về.

Hệ thống RAG trong đồ án có ba đóng góp so với RAG thông thường: *đối chiếu ba chiều* (CPE match + product/version match + range match), trong khi các hệ thống RAG thông thường chỉ dùng semantic similarity; *grounded verification* — chỉ giữ CVE mà LLM nêu nếu CVE đó thực sự xuất hiện trong tài liệu RAG đã truy hồi, giải quyết vấn đề hallucination; và *confidence labeling* — mỗi phát hiện gắn mức tin cậy `tool_verified`, `version_inferred` hoặc `llm_suggested`.

Về kiến trúc tích hợp, đồ án đề xuất mô hình client-server kết nối Django (máy chính) với Kali Linux (VM) qua HTTP API, cho phép LLM đóng vai trò orchestrator điều phối 60+ công cụ. Việc thêm công cụ mới chỉ cần đăng ký vào registry mà không sửa logic orchestrator, môi trường được tách biệt hoàn toàn: công cụ pentest chạy cách ly trên Kali VM.

### 1.4.2. Ý nghĩa thực tiễn

Hệ thống cung cấp môi trường thực hành an toàn cho sinh viên, nơi họ có thể trải nghiệm quy trình pentest đầy đủ (recon → discovery → scan → exploit → report) mà không cần thành thạo từng công cụ, quan sát AI Agent thực hiện từng bước để hiểu logic ra quyết định, tương tác qua tiếng Việt giúp giảm rào cản ngôn ngữ, với môi trường lab Docker tự chứa dễ thiết lập.

Về tự động hóa, pipeline Kali chạy từ nmap recon → crawl → quét → khai thác → đối chiếu CVE tự động. Luồng quét sau đăng nhập được tự động hóa hoàn toàn: Agent đăng nhập → lấy cookie → truyền cho sqlmap/dalfox — một luồng mà thực hiện thủ công cần nhiều bước phối hợp. Mỗi phát hiện kèm khuyến nghị phòng thủ có căn cứ, tham chiếu CVE thật từ kho RAG. Hệ thống được thiết kế mở rộng dễ dàng: thêm công cụ Kali chỉ cần viết wrapper theo mẫu `make_adder()` và đăng ký vào registry, thêm nguồn CVE bằng biến môi trường `RAG_KEYWORDS`, thay đổi LLM bằng biến `OLLAMA_MODEL`, cập nhật RAG tự động qua cron job hàng tuần. Toàn bộ suy luận AI chạy cục bộ nên dữ liệu kiểm thử không rời khỏi máy — đặc biệt quan trọng khi kết quả scan có thể chứa thông tin nhạy cảm về lỗ hổng hệ thống.

## 1.5. Phương pháp nghiên cứu

### 1.5.1. Phương pháp nghiên cứu lý thuyết

Đồ án thực hiện nghiên cứu tài liệu (literature review) trên năm nhóm chủ đề chính. Nhóm thứ nhất là **lỗ hổng bảo mật ứng dụng web**, bao gồm danh sách OWASP Top 10:2021 và hướng dẫn kiểm thử tương ứng, cơ sở dữ liệu CVE/NVD (cấu trúc dữ liệu, CVSS v2/v3.0/v3.1, CPE), các kỹ thuật tấn công web cơ bản (SQL Injection, XSS, CSRF, Command Injection) cùng phương pháp phòng thủ tương ứng (input validation, output encoding, parameterized queries, CSP, HSTS).

Nhóm thứ hai là **trí tuệ nhân tạo và mô hình ngôn ngữ lớn**, nghiên cứu kiến trúc Transformer và cơ chế attention, so sánh các họ model (GPT, Llama, Qwen), kỹ thuật prompt engineering (system prompt, few-shot, JSON mode), và vấn đề hallucination cùng các phương pháp giảm thiểu. Nhóm thứ ba là **AI Agent và giao thức MCP**, nghiên cứu kiến trúc ReAct (Reasoning + Acting), giao thức MCP (tool definition, tool calling, response format), và so sánh các framework agent (LangChain, CrewAI, AutoGPT) với kiến trúc tự xây dựng.

Nhóm thứ tư là **RAG (Retrieval-Augmented Generation)**, nghiên cứu kiến trúc ba giai đoạn indexing → retrieval → generation, embedding models và vector similarity search, so sánh các vector database (ChromaDB, Pinecone, Weaviate, FAISS), và các kỹ thuật nâng cao (chunking strategy, metadata filtering, re-ranking). Nhóm thứ năm là **công cụ kiểm thử bảo mật**, nghiên cứu tài liệu từng công cụ tích hợp, phân loại theo giai đoạn pentest, và format đầu ra (XML, JSON, text) để parser kết quả.

### 1.5.2. Phương pháp nghiên cứu thực nghiệm

Hệ thống được xây dựng theo phương pháp phát triển tăng dần (incremental development) qua 7 sprint:

1. *Sprint 1*: Khung Django cơ bản + import Nmap XML + hiển thị dịch vụ.
2. *Sprint 2*: Tích hợp Ollama + RAG (ChromaDB) + đánh giá rủi ro bằng AI.
3. *Sprint 3*: Browser MCP Server (7 tool) + Functional Agent.
4. *Sprint 4*: Trinh sát thụ động (Security Engine) + quét chủ động (Active Scanner).
5. *Sprint 5*: Kali Client-Server + 60+ tool wrappers + Registry + Orchestrator.
6. *Sprint 6*: Luồng xác thực (Agent đăng nhập → quét sau đăng nhập), pipeline tự động, chế độ agent.
7. *Sprint 7*: Dashboard hợp nhất, benchmark, báo cáo, tối ưu.

Môi trường thực nghiệm được thiết lập như sau:

| Thành phần | Cấu hình |
|---|---|
| Máy chính (host) | Ubuntu/Linux, Python 3.12+, Django 6.0, Ollama, Docker |
| Máy ảo Kali | Kali Linux (VirtualBox), 60+ công cụ pentest, Flask server |
| Mạng | Host-only network (192.168.56.0/24), socat forward cho lab |
| Lab DVWA | Docker, cổng 4280, PHP + MariaDB |
| Lab Juice Shop | Docker, cổng 3000, Node.js |
| LLM | Qwen2.5:7B-Instruct (mặc định), Qwen2.5-Coder:3B (tùy chọn) |

Hệ thống được đánh giá trên nhiều tiêu chí. Về *kiểm thử chức năng*, đánh giá tỉ lệ thành công đăng nhập DVWA, khả năng kiểm chứng khách quan (objective verification rate) và số bước trung bình để hoàn thành mục tiêu. Về *trinh sát thụ động*, đánh giá khả năng phát hiện đúng các header thiếu và cookie flags thiếu, cùng chất lượng khuyến nghị RAG. Về *quét chủ động*, đo true positive rate (phát hiện đúng SQLi/XSS trên DVWA ở security=low), false positive rate và phạm vi endpoint dò được. Về *pipeline Kali*, đánh giá số công cụ chạy thành công, số phát hiện và phân bố mức độ nghiêm trọng, chất lượng bề mặt tấn công khám phá được và thời gian chạy. Về *RAG và CVE*, đo precision, grounding rate và coverage.

## 1.6. Công nghệ sử dụng

### 1.6.1. Bảng tổng hợp công nghệ

| STT | Thành phần | Công nghệ | Phiên bản | Mục đích |
|---|---|---|---|---|
| 1 | Backend web | Django | 6.0.7 | Framework ứng dụng web, ORM, admin, template, URL routing |
| 2 | Ngôn ngữ lập trình | Python | 3.12+ | Ngôn ngữ chính cho toàn bộ hệ thống |
| 3 | CSDL quan hệ | SQLite | (tích hợp Python) | Lưu trữ dự án, kết quả kiểm thử, phát hiện bảo mật |
| 4 | CSDL vector | ChromaDB | 1.5.9 | Kho tri thức RAG: CVE và cẩm nang dịch vụ |
| 5 | LLM cục bộ | Ollama + Qwen2.5 | 7B-Instruct / 3B | Suy luận AI: ra quyết định, đánh giá rủi ro, hỏi-đáp |
| 6 | Trình duyệt tự động | Playwright + Chromium | 1.63.0 | Điều khiển trình duyệt cho AI Agent |
| 7 | Giao thức AI-Tool | MCP | 1.30.0 | Chuẩn hóa giao tiếp giữa Agent và 7 tool trình duyệt |
| 8 | HTTP client | Requests | 2.34.2 | Gọi API (Ollama, NVD, Kali Server) |
| 9 | Máy ảo bảo mật | Kali Linux + Flask | (VM VirtualBox) | Chạy 60+ công cụ pentest thật |
| 10 | Container | Docker Compose | v2 | Triển khai môi trường lab (DVWA + Juice Shop) |
| 11 | API lỗ hổng | NVD API | 2.0 | Tải dữ liệu CVE thực tế cho RAG |

### 1.6.2. Mô tả chi tiết các công nghệ chính

**Django** (phiên bản 6.0.7) là web framework Python mã nguồn mở theo kiến trúc MTV, đóng vai trò quản lý mô hình dữ liệu (7 model: TestProject, FunctionalTestCase, FunctionalTestRun, TestStepResult, SecurityScan, TargetAsset, Service, SecurityFinding), phục vụ giao diện web (dashboard, scan detail, report), cung cấp API endpoint cho tương tác AJAX, và xử lý upload file (Nmap XML) cùng quản lý media (screenshot).

**Ollama và Qwen2.5**: Ollama là nền tảng mã nguồn mở chạy LLM trên máy cục bộ, hỗ trợ GPU acceleration. Đồ án sử dụng hai model Qwen2.5 — họ model mã nguồn mở của Alibaba Cloud, hỗ trợ tiếng Việt tốt, có khả năng reasoning và structured output (JSON mode): **Qwen2.5:7B-Instruct** (mặc định, cho đánh giá rủi ro, hỏi-đáp phòng thủ và Kali Security Agent) và **Qwen2.5-Coder:3B** (nhẹ hơn, nhanh hơn, cho Functional Agent khi chỉ cần chọn click/fill/navigate).

**Playwright và Chromium**: Playwright là thư viện tự động hóa trình duyệt mã nguồn mở của Microsoft, được sử dụng để khởi tạo phiên Chromium headless cho mỗi lần chạy, thực hiện navigate, click, fill, get_text, screenshot qua API async, kiểm soát scope (chặn navigation ra ngoài allowed_hosts), xử lý redirect chain an toàn, và chặn popup, service worker, download.

**ChromaDB** là vector database mã nguồn mở lưu trữ hai collection: `collection_cve` (CVE với metadata product/version/CPE/range) và `collection_service_guide` (cẩm nang pentest dịch vụ), hỗ trợ truy hồi theo semantic similarity kết hợp metadata filtering, dữ liệu có thể rebuild từ file JSON gốc. **Kiến trúc Kali Client-Server** gồm Flask server tối giản trên Kali VM (endpoint `GET /health` và `POST /api/command`), `KaliClient` phía Django gọi API, mỗi công cụ Kali wrap thành tool Python đăng ký vào `ToolRegistry`, và `Orchestrator` điều phối theo pipeline cố định hoặc chế độ agent.

## 1.7. Cấu trúc đồ án

Đồ án được tổ chức thành 3 chương như sau:

**Chương 1 — Tổng quan về đồ án** (chương hiện tại)

Trình bày bối cảnh an ninh mạng và ứng dụng web, thực trạng kiểm thử bảo mật, xu hướng ứng dụng AI, phát biểu bài toán, mục tiêu chi tiết, đối tượng và phạm vi nghiên cứu, ý nghĩa khoa học và thực tiễn, phương pháp nghiên cứu, và công nghệ sử dụng.

**Chương 2 — Phân tích và thiết kế hệ thống**

Trình bày cơ sở lý thuyết (OWASP Top 10, kiến trúc AI Agent và ReAct loop, giao thức MCP, kỹ thuật RAG, cơ sở dữ liệu vector, hệ thống CVE/CVSS/CPE) làm nền tảng cho thiết kế. Mô tả chi tiết kiến trúc tổng thể hệ thống, thiết kế cơ sở dữ liệu (sơ đồ ERD, 8 model Django), thiết kế các module chính gồm Browser MCP Server, Functional Agent, Security Engine, Active Scanner, Kali Integration và RAG Pipeline. Chương cũng trình bày thiết kế giao diện và luồng hoạt động chi tiết.

**Chương 3 — Triển khai, thực nghiệm và kết luận**

Trình bày hướng dẫn cài đặt môi trường, kết quả triển khai (giao diện thực tế, ảnh chụp màn hình), kết quả thực nghiệm trên lab DVWA và Juice Shop (kiểm thử chức năng, trinh sát thụ động, quét chủ động, pipeline Kali, đối chiếu CVE qua RAG). Phân tích và đánh giá kết quả, so sánh với kiểm thử thủ công. Tổng kết kết quả đạt được, hạn chế và hướng phát triển.
