# CHƯƠNG 2: PHÂN TÍCH VÀ THIẾT KẾ HỆ THỐNG

## 2.1. Cơ sở lý thuyết

### 2.1.1. Kiến trúc AI Agent và vòng lặp ReAct

AI Agent là kiến trúc phần mềm trong đó mô hình ngôn ngữ lớn (LLM) không chỉ đóng vai trò sinh văn bản mà còn chủ động tương tác với môi trường bên ngoài thông qua các công cụ (tool). Khác với chatbot truyền thống chỉ xử lý đầu vào và trả lời, AI Agent có khả năng quan sát trạng thái môi trường, đưa ra quyết định, thực thi hành động, đánh giá kết quả và điều chỉnh chiến lược. Kiến trúc này cho phép AI giải quyết các bài toán phức tạp đòi hỏi nhiều bước, nhiều nguồn thông tin và khả năng thích ứng theo ngữ cảnh.

Vòng lặp ReAct (Reasoning + Acting) do Yao et al. đề xuất năm 2022 là một trong những kiến trúc agent phổ biến nhất. ReAct kết hợp hai khả năng: **reasoning** (suy luận — LLM phân tích tình huống, lập kế hoạch) và **acting** (hành động — LLM gọi tool để tương tác với môi trường). Mỗi vòng lặp gồm bốn giai đoạn: *Observe* — agent quan sát trạng thái hiện tại của môi trường (nội dung trang web, kết quả quét); *Think* — LLM suy luận dựa trên quan sát và mục tiêu, chọn hành động tiếp theo; *Act* — agent thực thi hành động đã chọn (click nút, chạy công cụ); *Observe* — agent quan sát kết quả hành động và quyết định tiếp tục hay kết thúc. Vòng lặp dừng khi LLM quyết định đã hoàn thành mục tiêu hoặc khi đạt giới hạn số bước cho phép.

Trong đồ án, kiến trúc ReAct được triển khai ở hai cấp. Ở cấp 1, *Functional Agent* thực hiện vòng lặp: gọi `inspect_page` để quan sát danh sách phần tử trên trang → LLM chọn hành động (`click`, `fill`, `navigate`) → thực thi → chụp `screenshot` làm bằng chứng → kiểm tra kết quả → lặp lại hoặc gọi `finish`. Ở cấp 2, *Kali Security Agent* thực hiện vòng lặp: nhận kết quả recon (Nmap) → LLM chọn công cụ tiếp theo từ catalog 60+ tool → thực thi → thu thập findings → chọn tool tiếp hoặc kết thúc.

### 2.1.2. Giao thức MCP (Model Context Protocol)

MCP (Model Context Protocol) là giao thức mở do Anthropic đề xuất, chuẩn hóa cách thức mô hình AI tương tác với các hệ thống và công cụ bên ngoài. Trước MCP, mỗi ứng dụng AI phải tự định nghĩa cách kết nối với từng tool, dẫn đến sự phân mảnh và khó mở rộng. MCP giải quyết vấn đề này bằng cách định nghĩa ba thành phần cốt lõi: **Tool** là hành động mà AI có thể gọi, mỗi tool có tên, mô tả, danh sách tham số và kiểu trả về được định nghĩa rõ ràng bằng JSON Schema; **Resource** là nguồn dữ liệu mà AI có thể đọc, cung cấp ngữ cảnh cho quá trình ra quyết định; và **Prompt** là mẫu hướng dẫn định hình cách AI sử dụng tool và resource.

Quy trình giao tiếp MCP diễn ra theo mô hình client-server. MCP Client (ứng dụng AI) gửi danh sách tool definitions cho LLM khi bắt đầu phiên. LLM phân tích yêu cầu người dùng và quyết định gọi tool nào với tham số gì, trả về JSON mô tả lời gọi tool. MCP Client thực thi lời gọi trên MCP Server (nơi tool thực sự chạy), nhận kết quả trả về dưới dạng JSON envelope chuẩn hóa, rồi đưa kết quả trở lại ngữ cảnh cho LLM để tiếp tục suy luận.

Trong đồ án, MCP được triển khai ở hai MCP Server. **Browser MCP Server** (`browser_tools`) cung cấp 7 tool thao tác trình duyệt: `navigate`, `inspect_page`, `click`, `fill`, `get_text`, `get_current_url`, `screenshot`. **Kali MCP Server** (`kali_vm/mcp_server.py`) cung cấp 20+ tool kiểm thử bảo mật trên máy ảo Kali Linux: `nmap`, `sqlmap`, `nuclei`, `dalfox`, `sslscan`, v.v. Cả hai server đều trả JSON envelope chuẩn hóa, kiểm tra scope trước khi thực thi, và Django đóng vai MCP Client gọi chung một giao thức.

### 2.1.3. Kỹ thuật RAG và cơ sở dữ liệu vector

RAG (Retrieval-Augmented Generation) là kiến trúc kết hợp hai thành phần: hệ thống truy hồi thông tin (information retrieval) và mô hình sinh văn bản (text generation). Thay vì dựa hoàn toàn vào kiến thức nội tại (parametric knowledge) đã được huấn luyện sẵn trong LLM, RAG bổ sung bước truy hồi tài liệu liên quan từ kho tri thức bên ngoài rồi đưa vào ngữ cảnh (context) cho LLM tham khảo khi trả lời. Kiến trúc này gồm ba giai đoạn: *Indexing* — tài liệu được chia nhỏ (chunking), chuyển thành vector nhúng (embedding) và lưu vào cơ sở dữ liệu vector; *Retrieval* — khi có truy vấn, hệ thống tìm các tài liệu có vector gần nhất (nearest neighbor search) với vector truy vấn; *Generation* — LLM nhận tài liệu truy hồi làm ngữ cảnh bổ sung và sinh câu trả lời.

Cơ sở dữ liệu vector (vector database) là hệ thống lưu trữ dữ liệu dưới dạng vector nhúng (embedding) trong không gian nhiều chiều, cho phép tìm kiếm theo độ tương đồng ngữ nghĩa (similarity search) thay vì đối sánh chính xác từ khóa. Khi một đoạn văn bản được chuyển thành vector qua mô hình embedding, hai đoạn có ý nghĩa tương đồng sẽ có vector gần nhau trong không gian, dù chúng dùng từ ngữ khác nhau. ChromaDB — vector database được sử dụng trong đồ án — là thư viện mã nguồn mở, nhẹ, hỗ trợ persistent storage trên ổ đĩa, tích hợp tốt với Python và có sẵn mô hình embedding mặc định.

Trong đồ án, RAG được nghiên cứu trong bối cảnh đặc thù: đối chiếu phiên bản dịch vụ với lỗ hổng CVE. Bối cảnh này đòi hỏi không chỉ tương đồng ngữ nghĩa mà còn cần truy hồi chính xác (exact matching) — ví dụ: Apache 2.4.49 phải khớp đúng CVE-2021-41773 ảnh hưởng Apache 2.4.49-2.4.50, không phải CVE khác của Apache phiên bản khác.

### 2.1.4. Hệ thống CVE, CVSS và CPE

**CVE (Common Vulnerabilities and Exposures)** là hệ thống định danh chuẩn quốc tế cho các lỗ hổng bảo mật đã được công bố. Mỗi lỗ hổng được gán một mã duy nhất theo format CVE-YYYY-NNNNN (ví dụ CVE-2021-44228). Cơ sở dữ liệu NVD (National Vulnerability Database) do NIST quản lý là nguồn chính thức chứa thông tin chi tiết về từng CVE, bao gồm mô tả, điểm nghiêm trọng, sản phẩm bị ảnh hưởng và khoảng phiên bản.

**CVSS (Common Vulnerability Scoring System)** là hệ thống chấm điểm đánh giá mức độ nghiêm trọng của lỗ hổng trên thang điểm 0.0 đến 10.0, chia thành năm mức: None (0.0), Low (0.1-3.9), Medium (4.0-6.9), High (7.0-8.9), Critical (9.0-10.0). CVSS hiện có ba phiên bản (v2, v3.0, v3.1); đồ án hỗ trợ cả ba với ưu tiên v3.1 → v3.0 → v2 khi trích xuất điểm.

**CPE (Common Platform Enumeration)** là chuẩn đặt tên có cấu trúc cho sản phẩm phần mềm và phần cứng, theo format `cpe:2.3:a:vendor:product:version:...`. Ví dụ: `cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*` đại diện cho Apache HTTP Server phiên bản 2.4.49. CPE cho phép đối chiếu tự động giữa phiên bản dịch vụ quan sát được (từ Nmap) với sản phẩm bị ảnh hưởng trong CVE, là cơ sở cho bước *version matching* trong pipeline RAG của đồ án.

## 2.2. Phân tích yêu cầu và kiến trúc tổng thể

### 2.2.1. Yêu cầu hệ thống

Hệ thống cần đáp ứng các yêu cầu chức năng sau: cho phép tạo và quản lý dự án kiểm thử với URL mục tiêu và danh sách host cho phép; thực hiện kiểm thử chức năng tự động bằng AI Agent điều khiển trình duyệt, hỗ trợ đầu vào bằng tiếng Việt; thực hiện kiểm thử bảo mật đa tầng gồm trinh sát thụ động (kiểm tra header, cookie, TLS), quét chủ động benign (phát hiện dấu hiệu XSS và SQLi), và tích hợp pipeline công cụ Kali Linux; đối chiếu kết quả với kho tri thức CVE thực tế qua hệ thống RAG; hiển thị kết quả trên dashboard web tập trung kèm khuyến nghị phòng thủ; và hỗ trợ luồng quét sau đăng nhập (authenticated scanning) tự động.

Về yêu cầu phi chức năng, hệ thống phải đảm bảo an toàn tuyệt đối — chỉ hoạt động trên host nội bộ (loopback, private IP), payload quét chủ động hoàn toàn benign, không khai thác lỗ hổng. Hệ thống phải hoạt động offline (suy luận AI cục bộ qua Ollama, không gọi API đám mây). Kiến trúc phải mở rộng được — thêm công cụ Kali mới chỉ cần đăng ký vào registry, thêm nguồn CVE chỉ cần cấu hình biến môi trường. Giao diện phải thân thiện, hỗ trợ tiếng Việt cho sinh viên Việt Nam.

### 2.2.2. Sơ đồ use case

Hệ thống có một tác nhân chính là **Người dùng** (sinh viên/pentester), tương tác với bốn nhóm use case. Nhóm thứ nhất là *Quản lý dự án* gồm: tạo dự án kiểm thử mới, cấu hình URL mục tiêu và danh sách host cho phép, import kết quả Nmap XML. Nhóm thứ hai là *Kiểm thử chức năng* gồm: nhập URL và mô tả yêu cầu bằng tiếng Việt, chạy AI Agent, xem kết quả từng bước kèm ảnh chụp. Nhóm thứ ba là *Kiểm thử bảo mật* gồm: chạy trinh sát thụ động, chạy quét chủ động (cần xác nhận), chạy pipeline Kali đầy đủ, xem phát hiện bảo mật theo mức độ nghiêm trọng. Nhóm thứ tư là *Phân tích và báo cáo* gồm: đánh giá rủi ro bằng AI (Ollama + RAG), hỏi-đáp phòng thủ theo từng máy mục tiêu, xem chi tiết phát hiện kèm CVE và khuyến nghị.

*[Hình 2.1. Sơ đồ use case hệ thống]*

### 2.2.3. Kiến trúc tổng thể

Kiến trúc hệ thống được thiết kế theo mô hình phân tầng, bao gồm năm thành phần chính kết nối với nhau qua các giao thức chuẩn hóa.

**Tầng giao diện (Presentation Layer)** bao gồm Django Template Engine phục vụ giao diện web với 3 tab dashboard chính (Quản lý dự án, Kiểm thử chức năng, Trinh sát & Bảo mật), các trang chi tiết (scan detail, finding detail, project detail) và API JSON cho tích hợp. Người dùng tương tác hoàn toàn qua trình duyệt web.

**Tầng ứng dụng (Application Layer)** là lõi xử lý logic, gồm bốn module chính. *Functional Agent* điều khiển trình duyệt Chromium qua 7 tool MCP để kiểm thử chức năng. *Security Engine* thực hiện trinh sát thụ động (kiểm tra header, cookie, TLS). *Active Scanner* quét chủ động benign phát hiện dấu hiệu XSS và SQLi. *Kali Orchestrator* điều phối pipeline công cụ pentest trên máy ảo Kali.

**Tầng dữ liệu (Data Layer)** gồm SQLite lưu trữ dữ liệu ứng dụng (dự án, kết quả kiểm thử, phát hiện bảo mật) và ChromaDB lưu trữ kho tri thức vector (CVE, cẩm nang dịch vụ) phục vụ RAG. Dữ liệu CVE được tải từ NVD API 2.0 và cập nhật định kỳ hàng tuần.

**Tầng suy luận AI (AI Inference Layer)** sử dụng Ollama chạy cục bộ với hai model Qwen2.5: 7B-Instruct cho đánh giá rủi ro, hỏi-đáp phòng thủ và Kali Security Agent; Coder:3B cho Functional Agent. Mọi suy luận diễn ra trên máy cục bộ, không gửi dữ liệu ra ngoài.

**Tầng công cụ bảo mật (Security Tools Layer)** gồm máy ảo Kali Linux chạy Kali MCP Server (FastMCP), đăng ký hơn 60 công cụ pentest thật dưới dạng MCP Tool với JSON Schema. Django giao tiếp với Kali qua giao thức MCP/SSE trên mạng host-only (192.168.56.0/24), cùng giao thức với Browser MCP Server. Môi trường lab (DVWA, Juice Shop) chạy trên Docker ở máy chính.

*[Hình 2.2. Sơ đồ kiến trúc tổng thể hệ thống]*

Luồng dữ liệu chính trong hệ thống diễn ra như sau: Người dùng tạo dự án và nhập URL mục tiêu qua dashboard. Khi chạy kiểm thử chức năng, Functional Agent mở trình duyệt Chromium, gọi LLM qua Ollama để suy luận, thực thi hành động qua MCP tool, lưu kết quả từng bước (TestStepResult) kèm screenshot vào SQLite. Khi chạy kiểm thử bảo mật, Security Engine và Active Scanner gửi HTTP request trực tiếp đến mục tiêu, lưu phát hiện (SecurityFinding) vào SQLite. Khi chạy pipeline Kali, Orchestrator gọi tool qua MCP Client đến Kali MCP Server trên Kali VM, server thực thi công cụ pentest và trả kết quả có cấu trúc (findings chuẩn hóa) qua giao thức MCP. Ở mọi tầng, kết quả được đối chiếu với ChromaDB qua module RAG để bổ sung thông tin CVE và khuyến nghị phòng thủ.

## 2.3. Thiết kế cơ sở dữ liệu

### 2.3.1. Sơ đồ quan hệ thực thể (ERD)

Cơ sở dữ liệu ứng dụng sử dụng SQLite, thiết kế gồm 8 bảng (model Django) chia thành ba nhóm chức năng: nhóm chung, nhóm kiểm thử chức năng và nhóm kiểm thử bảo mật.

*[Hình 2.3. Sơ đồ quan hệ thực thể (ERD)]*

### 2.3.2. Mô tả chi tiết các bảng

**TestProject** là bảng trung tâm, đại diện cho một website hoặc hệ thống cần kiểm thử. Mỗi dự án có tên (`name`), URL mục tiêu (`target_url`), mô tả yêu cầu kiểm thử (`description`), và danh sách host cho phép (`allowed_hosts`) — mỗi dòng một host/IP/CIDR, giới hạn phạm vi mà các công cụ bảo mật được phép quét. Trường `owner` liên kết với bảng User của Django để phân quyền.

**FunctionalTestCase** lưu trữ test case do AI sinh hoặc người dùng tự viết, thuộc một dự án. Mỗi test case có tên, danh sách các bước kiểm thử (`steps` — JSON array gồm `no`, `action`, `expected`), kết quả mong đợi, nguồn tạo (AI hoặc thủ công), và trạng thái duyệt (`approved`). **FunctionalTestRun** ghi nhận mỗi lần chạy test case, với trạng thái (PENDING, RUNNING, PASS, FAIL, ERROR), kết quả thực tế, tên model LLM đã dùng, và thời gian bắt đầu/kết thúc. **TestStepResult** là bảng chi tiết nhất, lưu vết từng hành động của Agent trong một lần chạy: số bước, mô tả hành động, tên MCP tool đã gọi, tham số đầu vào (JSON), kết quả trả về (JSON), đường dẫn ảnh screenshot, trạng thái bước và thời gian thực thi (ms). Quan hệ: TestProject → (1:N) → FunctionalTestCase → (1:N) → FunctionalTestRun → (1:N) → TestStepResult.

**SecurityScan** đại diện cho một phiên kiểm thử bảo mật, thuộc một dự án, với mục tiêu quét, trạng thái (PENDING, RUNNING, COMPLETED, PARTIAL, FAILED), phương pháp quét (nmap, nmap-import) và thời gian. **TargetAsset** lưu thông tin máy mục tiêu (IP, hostname, hệ điều hành) phát hiện được trong một lần quét, thuộc một dự án. **Service** lưu cổng và dịch vụ mở trên mỗi máy mục tiêu, bao gồm số cổng, giao thức, tên dịch vụ, sản phẩm, phiên bản và CPE — dữ liệu này thường đến từ kết quả Nmap. **SecurityFinding** là bảng quan trọng nhất phía bảo mật, lưu từng phát hiện kèm tiêu đề, danh mục (outdated_service, missing_header, weak_tls...), mức độ nghiêm trọng (info, low, medium, high, critical), mức tin cậy (tool_verified, version_inferred, llm_suggested), bằng chứng, CVE liên quan (JSON array), mô tả và khuyến nghị phòng thủ. Quan hệ: TestProject → (1:N) → SecurityScan → (1:N) → TargetAsset → (1:N) → Service; SecurityScan → (1:N) → SecurityFinding, TargetAsset → (1:N) → SecurityFinding, Service → (0:N) → SecurityFinding.

| Bảng | Số trường | Vai trò |
|---|---|---|
| TestProject | 6 | Dự án kiểm thử (trung tâm) |
| FunctionalTestCase | 7 | Test case chức năng |
| FunctionalTestRun | 7 | Lần chạy test case |
| TestStepResult | 9 | Từng bước của Agent |
| SecurityScan | 7 | Phiên quét bảo mật |
| TargetAsset | 6 | Máy mục tiêu (IP/Host) |
| Service | 8 | Cổng/dịch vụ mở |
| SecurityFinding | 12 | Phát hiện bảo mật |

## 2.4. Thiết kế chi tiết các module

### 2.4.1. Browser MCP Server

Module `browser_tools` triển khai MCP Server cho trình duyệt, cung cấp 7 tool chuẩn hóa để AI Agent tương tác với trang web. Kiến trúc module gồm hai lớp: lớp `BrowserSession` quản lý phiên trình duyệt Chromium (khởi tạo, cấu hình, đóng phiên) và lớp `tools` chứa 7 hàm async tương ứng với 7 tool MCP.

*[Hình 2.4. Kiến trúc Browser MCP Server]*

Mỗi phiên trình duyệt được khởi tạo bằng Playwright với chế độ headless, tạo browser context riêng biệt cho mỗi lần chạy để tránh xung đột cookie/session. Hệ thống kiểm soát phạm vi (scope) ở nhiều cấp: trước khi `navigate`, kiểm tra URL đích có thuộc `allowed_hosts` hay không; khi trang redirect, hệ thống fetch từng bước và kiểm tra scope trước khi follow; chặn popup, service worker và download để giảm bề mặt tương tác không mong muốn. Mật khẩu trong kết quả `inspect_page` được thay thế bằng `********` trước khi trả về cho LLM, đảm bảo giá trị thực không bị lộ trong prompt hoặc log.

Tool `inspect_page` là tool quan trọng nhất, trả về danh sách phần tử tương tác trên trang (textbox, button, link, combobox, checkbox) với `ref` duy nhất (ví dụ `e1`, `e2`), tên/nhãn, loại phần tử và giá trị hiện tại. LLM sử dụng danh sách này để quyết định hành động tiếp theo. Tool `screenshot` chụp ảnh trang ở thời điểm hiện tại, lưu vào thư mục `media/` với tên file duy nhất, phục vụ làm bằng chứng kiểm thử.

| Tool | Tham số | Chức năng |
|---|---|---|
| navigate | url | Mở URL mới trong trình duyệt |
| inspect_page | max_elements | Liệt kê phần tử tương tác (ref, tên, loại, giá trị) |
| click | ref | Bấm phần tử theo ref |
| fill | ref, value | Điền giá trị vào ô input theo ref |
| get_text | ref | Đọc nội dung văn bản (trang hoặc phần tử) |
| get_current_url | — | Lấy URL hiện tại của trang |
| screenshot | name | Chụp ảnh trang làm bằng chứng |

### 2.4.2. Functional Agent

Functional Agent là module thực hiện kiểm thử chức năng tự động, nhận đầu vào gồm URL mục tiêu và mô tả yêu cầu kiểm thử bằng tiếng Việt (ví dụ "Đăng nhập với admin/password rồi kiểm tra tiêu đề trang"), tự động thực hiện các bước cần thiết trên trình duyệt và trả về kết quả PASS/FAIL kèm bằng chứng.

*[Hình 2.5. Sơ đồ hoạt động Functional Agent]*

Quy trình hoạt động chi tiết gồm các bước: khởi tạo BrowserSession mới với scope giới hạn → gọi `navigate` để mở URL mục tiêu → vào vòng lặp ReAct (tối đa N bước): gọi `inspect_page` lấy danh sách phần tử → xây dựng prompt cho LLM (gồm system rules, mục tiêu, danh sách phần tử, lịch sử hành động) → gửi prompt đến Ollama → parse JSON response từ LLM → thực thi tool được chọn (`click`/`fill`/`get_text`/`navigate`/`finish`) → gọi `screenshot` chụp bằng chứng → lưu TestStepResult → kiểm tra nếu LLM gọi `finish` thì thoát vòng lặp.

Agent có nhiều cơ chế đảm bảo chất lượng. Thứ nhất là **kiểm chứng khách quan (objective verification)**: khi LLM gọi `finish` với verdict PASS, hệ thống không tin ngay mà kiểm tra `check_value` (chuỗi chứng tỏ thành công, ví dụ "Logout" sau đăng nhập) có thực sự xuất hiện trên trang hay không, bằng cách gọi `get_text` và tìm chuỗi. Chỉ khi tìm thấy, kết quả mới được xác nhận PASS. Thứ hai là **nâng self-verdict (self-verdict correction)**: khi LLM 7B đánh giá sai (ví dụ: đã đăng nhập thành công nhưng model báo FAIL vì không nhận ra dấu hiệu), hệ thống tự kiểm chứng bằng dấu hiệu khách quan. Thứ ba là **chống lặp hành động**: nếu LLM chọn hành động giống hệt bước trước (cùng tool, cùng ref, cùng value), hệ thống bỏ qua và yêu cầu LLM chọn lại. Thứ tư là **chống bỏ cuộc sớm**: nếu LLM gọi `finish` quá sớm (chưa thực hiện đủ hành động cần thiết), hệ thống nhắc LLM tiếp tục.

Sau khi kiểm thử chức năng hoàn tất, nếu Agent đã đăng nhập thành công, hệ thống trích xuất cookie phiên từ browser context. Cookie này được chuyển cho Active Scanner và Kali Orchestrator (truyền qua tham số `--cookie` của SQLMap/Dalfox) để quét các trang cần xác thực — tạo thành luồng kiểm thử sau đăng nhập tự động hoàn toàn.

### 2.4.3. Security Engine và Active Scanner

**Security Engine** thực hiện trinh sát thụ động (passive reconnaissance), chỉ đọc phản hồi HTTP mà không gửi payload tấn công. Module kiểm tra bốn nhóm chính. Nhóm HTTP Security Headers kiểm tra sự hiện diện của 5 header bảo mật quan trọng: `Strict-Transport-Security` (HSTS), `Content-Security-Policy` (CSP), `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`. Nhóm Cookie Security phân tích thuộc tính bảo mật của cookie phiên: flag `Secure` (chỉ gửi qua HTTPS), `HttpOnly` (chống đọc bằng JavaScript), `SameSite` (chống CSRF). Nhóm TLS/SSL kiểm tra phiên bản giao thức (phát hiện SSLv3/TLS 1.0/1.1 yếu) và tình trạng chứng chỉ (hết hạn, sắp hết hạn, không hợp lệ). Nhóm thông tin nhạy cảm kiểm tra `robots.txt` để phát hiện lộ đường dẫn quản trị. Mỗi phát hiện được đối chiếu với kho tri thức RAG để gợi ý khắc phục cụ thể.

**Active Scanner** thực hiện quét chủ động benign, gửi payload kiểm thử an toàn vào các tham số rồi phân tích phản hồi. Module có hai khả năng phát hiện chính. Phát hiện Reflected XSS: hệ thống tạo chuỗi đánh dấu ngẫu nhiên (ví dụ `xss_a1b2c3`) kèm ký tự đặc biệt HTML (`<`, `>`, `"`, `'`), chèn vào tham số URL rồi kiểm tra xem chuỗi có bị phản chiếu nguyên văn trong phản hồi HTML hay không — nếu có, trang không escape đầu vào và có dấu hiệu XSS. Phát hiện SQL Injection error-based: hệ thống chèn một dấu nháy đơn (`'`) vào tham số và kiểm tra phản hồi có chứa thông báo lỗi SQL đặc trưng của MySQL, PostgreSQL, SQLite, MSSQL hay Oracle (dùng regex pattern matching) — nếu có, ứng dụng truyền trực tiếp đầu vào vào câu SQL mà không escape.

*[Hình 2.6. Luồng hoạt động quét bảo mật đa tầng]*

Active Scanner có các ràng buộc an toàn bắt buộc: hàm `is_lab_host()` kiểm tra mọi mục tiêu trước khi quét, chỉ chấp nhận loopback (127.0.0.1, ::1, localhost) hoặc IP private (10.x, 172.16-31.x, 192.168.x), từ chối tuyệt đối mục tiêu công khai; chỉ dùng HTTP GET, không POST/PUT/DELETE; payload hoàn toàn benign (chuỗi đánh dấu và một dấu nháy), không gửi câu lệnh phá hoại; và quét chủ động yêu cầu người dùng tích checkbox xác nhận trước khi chạy. Module cũng tự dò endpoint trên trang: tìm link có `?param=value` và form GET để mở rộng bề mặt quét.

### 2.4.4. Kali MCP Server

Hệ thống tích hợp máy ảo Kali Linux qua giao thức MCP (Model Context Protocol), chuẩn hóa việc gọi hơn 60 công cụ pentest thật giống cách Browser MCP Server chuẩn hóa thao tác trình duyệt. Kiến trúc này thống nhất toàn bộ hệ thống dưới một giao thức duy nhất: Django đóng vai MCP Client, còn cả Browser lẫn Kali VM đều là MCP Server.

*[Hình 2.7. Kiến trúc Kali MCP Server]*

**Kali MCP Server (Kali VM)**: Module `kali_vm/mcp_server.py` xây dựng trên thư viện FastMCP, đăng ký mỗi công cụ pentest thành một MCP Tool với tên, mô tả tiếng Việt, tham số có kiểu dữ liệu (JSON Schema) và giá trị mặc định. Ví dụ tool `nmap` có ba tham số: `target: str` (bắt buộc), `ports: str = "1-10000"`, `scripts: bool = False`; tool `sqlmap` có `url: str` và `cookie: str = ""`. Mỗi tool tự xây dựng lệnh shell từ tham số đầu vào, thực thi trong subprocess, parse kết quả stdout thành danh sách findings chuẩn hóa `{tool, severity, title, description, recommendation}`, và trả về JSON envelope cho MCP Client. Server chạy trên SSE transport tại cổng 5000, mạng host-only (192.168.56.0/24). Mục tiêu lab (Docker trên máy chính) được forward qua socat từ IP 192.168.56.1 để Kali có thể quét.

Kali MCP Server phân 20+ tool thành 7 nhóm theo chức năng:

| Nhóm | Tool tiêu biểu | Chức năng |
|---|---|---|
| Recon & OSINT | nmap, masscan, whois | Quét cổng, phát hiện dịch vụ, tra WHOIS |
| DNS & Web Discovery | whatweb, gobuster, nikto, dirsearch, wafw00f | Nhận diện công nghệ, dò thư mục ẩn, phát hiện WAF |
| Web Crawling | katana, hakrawler, arjun | Crawl URL, phát hiện tham số ẩn |
| Vuln Scanners | nuclei, wpscan | Quét lỗ hổng theo template CVE, WordPress |
| Exploitation | sqlmap, dalfox, commix, searchsploit | Xác nhận SQLi, XSS, Command Injection |
| SSL/TLS | sslscan, testssl | Kiểm tra cấu hình SSL/TLS, cipher |
| Passwords & Auth | hydra | Brute-force đăng nhập (chỉ trên lab) |

Mỗi tool có hàm `_guard_or_raise()` kiểm tra host trước khi thực thi — chỉ chấp nhận loopback hoặc IP private, từ chối mục tiêu công khai. Guard nằm ngay trên server, đảm bảo an toàn ngay cả khi client bị lỗi hoặc bị bypass.

**MCP Client (Django)**: Module `analyzer/kali/mcp_client.py` triển khai `KaliMCPClient` kết nối tới Kali MCP Server qua SSE transport, cung cấp ba phương thức: `list_tools()` lấy danh sách tool kèm JSON Schema, `call_tool(name, **kwargs)` gọi tool theo tên với tham số có kiểu, và `health()` kiểm tra kết nối. Lớp `MCPToolRegistry` bọc ngoài MCP Client, cung cấp giao diện `list()`, `call()`, `categories()` tương thích hoàn toàn với `ToolRegistry` cũ — Orchestrator không cần sửa code.

So với kiến trúc HTTP thô trước đó (gửi lệnh shell qua `POST /api/command`), MCP mang lại ba ưu điểm. Thứ nhất, **an toàn hơn**: thay vì nhận lệnh shell tùy ý, server chỉ chấp nhận tool đã đăng ký với tham số đã khai báo kiểu — không thể inject lệnh ngoài ý muốn. Thứ hai, **khám phá tự động**: LLM Agent có thể gọi `list_tools()` để biết tool nào khả dụng và tham số ra sao, thay vì phải hardcode catalog. Thứ ba, **thống nhất giao thức**: cả Browser (7 tool) và Kali (20+ tool) đều dùng MCP, LLM chỉ cần học một cách gọi tool.

**Hai chế độ điều phối**: *Pipeline cố định* chạy theo trình tự đã định: Nmap recon → WhatWeb nhận diện công nghệ → Katana/Hakrawler/Arjun crawl & mining tham số → Nuclei/Nikto quét lỗ hổng → SQLMap/Dalfox khai thác. Mỗi bước kiểm tra target còn sống (`_alive()`) trước khi khai thác, tránh fuzz vào khoảng không nếu bước trước đã làm target ngừng phản hồi. *Chế độ Agent* cho LLM chọn tool tiếp theo dựa trên kết quả bước trước: LLM nhận catalog tool từ MCP Server (gọi `list_tools()`), danh sách tool đã chạy, findings hiện tại, và trả JSON `{tool, reason}` hoặc `{done: true}`. Nếu LLM không khả dụng (lỗi Ollama, timeout), hệ thống tự fallback về pipeline cố định, đảm bảo kết quả luôn được trả về.

### 2.4.5. Pipeline RAG

Pipeline RAG trong đồ án thực hiện đối chiếu kết quả kiểm thử với kho tri thức CVE thực tế, bổ sung thông tin lỗ hổng và khuyến nghị phòng thủ có căn cứ.

*[Hình 2.8. Quy trình Pipeline RAG]*

**Giai đoạn xây dựng kho tri thức (Indexing)**: Script `fetch_nvd_cve.py` tải dữ liệu CVE từ NVD API 2.0 cho 28+ loại dịch vụ phổ biến (OpenSSH, Apache, Nginx, MySQL, PostgreSQL, Redis, WordPress, PHP, OpenSSL...), trích xuất metadata gồm mã CVE, điểm CVSS (ưu tiên v3.1 → v3.0 → v2), mô tả, CPE, product, version và khoảng phiên bản bị ảnh hưởng (versionStartIncluding/Excluding, versionEndIncluding/Excluding). Script `rebuild_rag.py` đọc các file JSON gốc, tạo embedding và lưu vào ChromaDB với hai collection: `collection_cve` chứa dữ liệu CVE và `collection_service_guide` chứa cẩm nang kiểm thử dịch vụ.

**Giai đoạn truy hồi (Retrieval)**: Khi có kết quả kiểm thử (ví dụ: Nmap phát hiện Apache 2.4.49 trên cổng 80), module `analysis.py` xây dựng truy vấn từ thông tin dịch vụ (`product + service_name + version`) và query ChromaDB để lấy tài liệu liên quan. Việc đối chiếu CVE được thực hiện theo ba cách: trùng CPE chính xác (cpe trong kết quả Nmap khớp cpe trong CVE), trùng product + version (tên sản phẩm và phiên bản khớp), và phiên bản quan sát nằm trong khoảng bị ảnh hưởng (sử dụng hàm `version_in_range()` so sánh phiên bản quan sát với versionStart/End từ NVD).

**Giai đoạn sinh (Generation)**: Tài liệu CVE truy hồi được đưa vào prompt cho LLM (Ollama) cùng với thông tin dịch vụ, LLM sinh đánh giá rủi ro và khuyến nghị phòng thủ. Cơ chế **grounded verification** kiểm tra: với mỗi mã CVE mà LLM nêu trong câu trả lời, hệ thống xác minh CVE đó có thực sự xuất hiện trong tài liệu RAG đã truy hồi hay không — CVE bịa sẽ bị loại bỏ tự động, chỉ giữ CVE có nguồn gốc. Mỗi phát hiện được gắn **mức tin cậy**: `tool_verified` khi công cụ (Nmap, Nuclei...) trực tiếp xác nhận, `version_inferred` khi suy ra từ phiên bản/CPE khớp với CVE trong NVD, `llm_suggested` khi chỉ có LLM đề xuất mà chưa được xác minh bằng nguồn khác.

## 2.5. Luồng hoạt động và thiết kế giao diện

### 2.5.1. Luồng hoạt động tổng thể

Toàn bộ quy trình kiểm thử trên hệ thống diễn ra qua sáu giai đoạn, mô tả trong sơ đồ hoạt động tổng thể.

*[Hình 2.9. Sơ đồ hoạt động tổng thể của hệ thống]*

**Giai đoạn 1 — Khởi tạo dự án**: Người dùng tạo dự án mới trên dashboard, nhập URL mục tiêu (ví dụ `http://127.0.0.1:4280/`) và mô tả yêu cầu. Hệ thống tạo bản ghi TestProject trong cơ sở dữ liệu.

**Giai đoạn 2 — Kiểm thử chức năng (tùy chọn)**: Người dùng nhập mô tả kiểm thử bằng tiếng Việt (ví dụ "Đăng nhập DVWA với admin/password"). Functional Agent mở trình duyệt, thực hiện vòng lặp ReAct, lưu kết quả từng bước. Nếu đăng nhập thành công, cookie phiên được trích xuất cho giai đoạn sau.

**Giai đoạn 3 — Trinh sát thụ động**: Security Engine gửi HTTP request đến mục tiêu, phân tích response header, cookie, TLS. Mỗi vấn đề phát hiện được lưu thành SecurityFinding với mức tin cậy và khuyến nghị từ RAG.

**Giai đoạn 4 — Quét chủ động (cần xác nhận)**: Sau khi người dùng tích checkbox xác nhận, Active Scanner chèn payload benign vào các tham số trên trang, kiểm tra phản hồi để phát hiện dấu hiệu XSS và SQLi.

**Giai đoạn 5 — Pipeline Kali (tùy chọn)**: Orchestrator điều phối chuỗi công cụ trên Kali VM: Nmap → WhatWeb → Crawl → Scan → Exploit. Chế độ Agent cho phép LLM chọn tool linh hoạt. Cookie phiên từ giai đoạn 2 được truyền cho SQLMap/Dalfox để quét vùng sau đăng nhập.

**Giai đoạn 6 — Phân tích và báo cáo**: Kết quả từ tất cả các tầng được tổng hợp, đối chiếu CVE qua RAG, hiển thị trên dashboard với phân loại theo mức độ nghiêm trọng (Critical, High, Medium, Low, Info). Người dùng có thể xem chi tiết từng phát hiện kèm bằng chứng, CVE liên quan và khuyến nghị, hoặc hỏi-đáp phòng thủ bằng AI.

### 2.5.2. Luồng kiểm thử sau đăng nhập (Authenticated Scanning)

Một trong những tính năng quan trọng của hệ thống là khả năng tự động quét vùng sau đăng nhập mà không cần người dùng cung cấp cookie thủ công. Luồng này kết nối Functional Agent với Active Scanner và Kali Orchestrator.

*[Hình 2.10. Luồng kiểm thử sau đăng nhập]*

Quy trình diễn ra như sau: Functional Agent nhận yêu cầu đăng nhập (ví dụ "Đăng nhập DVWA với admin/password") → Agent mở trang login, inspect_page tìm ô username/password, fill lần lượt, click nút Login → Agent kiểm chứng đăng nhập thành công (tìm "Logout" trên trang) → Hệ thống gọi Playwright API `context.cookies()` để trích xuất tất cả cookie từ browser context → Hàm `cookies_to_header()` chuyển danh sách cookie thành chuỗi header `name=value; name2=value2`, chỉ giữ cookie khớp host mục tiêu → Cookie header được truyền cho Active Scanner (đặt vào `requests.Session`) và Kali Orchestrator (truyền qua tham số `--cookie` của SQLMap và Dalfox) → Các công cụ quét sử dụng phiên đăng nhập để truy cập trang cần xác thực.

### 2.5.3. Thiết kế giao diện

Dashboard web Django được thiết kế với 3 tab chính phục vụ các nhu cầu khác nhau.

**Tab Quản lý dự án** hiển thị danh sách dự án kiểm thử đã tạo, cho phép tạo dự án mới (nhập tên, URL, mô tả, allowed_hosts), import kết quả Nmap XML để tạo TargetAsset và Service tự động, chạy recon qua Kali, và đánh giá rủi ro bằng AI (Ollama + RAG). Mỗi dự án hiển thị tóm tắt: số máy mục tiêu, số dịch vụ phát hiện, số phát hiện bảo mật theo mức độ.

**Tab Kiểm thử chức năng** gồm form nhập URL mục tiêu và mô tả yêu cầu bằng tiếng Việt. Khi chạy, giao diện hiển thị kết quả từng bước của Agent theo thời gian thực: số bước, hành động (fill username, click Login...), tool MCP đã gọi, kết quả (PASS/FAIL/ERROR), và ảnh chụp screenshot tương ứng. Kết quả cuối cùng hiển thị verdict tổng thể (PASS/FAIL) kèm lý do.

**Tab Trinh sát & Bảo mật** cung cấp giao diện chạy trinh sát thụ động (không cần xác nhận), quét chủ động (cần tích checkbox xác nhận), và pipeline Kali đầy đủ. Kết quả hiển thị danh sách phát hiện bảo mật với biểu tượng mức độ nghiêm trọng (Critical đỏ, High cam, Medium vàng, Low xanh, Info xám). Mỗi phát hiện có thể mở trang chi tiết hiển thị bằng chứng, CVE liên quan, mô tả và khuyến nghị phòng thủ.

Ngoài dashboard chính, hệ thống còn có **trang chi tiết quét (Scan Detail)** hiển thị danh sách máy mục tiêu, dịch vụ trên mỗi máy, pipeline steps đã chạy và findings theo mức độ; **trang chi tiết phát hiện (Finding Detail)** gồm bằng chứng chi tiết, CVE liên quan (link đến NVD), khuyến nghị từ RAG và mức tin cậy; và **API JSON** cho tích hợp hoặc tự động hóa.
