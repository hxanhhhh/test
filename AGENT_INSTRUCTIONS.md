# CLAUDE.md — Quy tắc làm việc cho dự án web_sec_test

## BẮT ĐẦU MỖI PHIÊN
1. **Đọc `PROJECT_CONTEXT.md` trước tiên** (ở thư mục gốc dự án) để nắm mục tiêu, kiến trúc, tiến độ, lỗi hiện tại, việc tiếp theo và VỊ TRÍ mã nguồn đang làm.
2. Trọng tâm hiện tại: tầng **Checklist bảo mật sau đăng nhập** — xem mục 6, 7, 10, 11, 12 của PROJECT_CONTEXT.md.
3. Kiểm tra nhanh môi trường trước khi chạy thật: `curl -s http://127.0.0.1:8000/api/kali-status/` (mong `ok:true`). Nếu offline → xem mục 9 (SSH tunnel + token + runserver).

## MÔI TRƯỜNG
- Backend chạy bằng **WSL** + venv `/mnt/d/DoAn_WebSec/web_sec_test/.venv` (Python 3.14). KHÔNG dùng Python Windows. Mọi lệnh Django qua `wsl bash -lc "cd /mnt/d/DoAn_WebSec/web_sec_test && ./.venv/bin/python manage.py ..."`.
- Kali là VM riêng (`192.168.85.138`); Backend tới Kali qua **SSH tunnel** `127.0.0.1:5000`. WSL IP (`172.28.245.115`) là ĐỘNG — nếu đổi phải cập nhật `KALI_LAB_MAP` (.env) và `KALI_ALLOWED_TARGETS` (Kali).
- Django dev server dùng `--noreload`; **khởi động lại server sau khi sửa code Python** để nạp thay đổi (autoreload không bắt được sửa đổi qua ranh giới Windows↔WSL). Server khởi động chậm ~15s (import chromadb/playwright) — chờ trước khi curl.

## AN TOÀN & ĐẠO ĐỨC (bắt buộc)
- Chỉ kiểm thử **host lab** (loopback / IP private đã allowlist). Mọi tool qua `guard()` + server Kali chặn mục tiêu ngoài lab.
- **KHÔNG tự chạy kiểm thử chủ động** (sqlmap/dalfox/commix/nuclei/nikto thật lên lab) **khi người dùng chưa xác nhận**.
- **KHÔNG đọc, in, hay ghi secret** (token `KALI_API_TOKEN`, `NVD_API_KEY`, mật khẩu…). Chúng ở `.env` (đã .gitignore). Khi cần đối chiếu token, chỉ dùng dấu vân tay băm, không in giá trị.
- Không commit/push nếu người dùng không yêu cầu.

## CÁCH LÀM VIỆC (đã thống nhất với người dùng)
- **Thay đổi tối thiểu, đúng công đoạn bị lỗi.** Không refactor lan man, không thêm tính năng, không đổi hạ tầng đang chạy nếu không cần.
- Khi kiểm chứng thật: **chạy TỪNG mục lỗ hổng một**, không gộp nhiều mục vào một lần.
- **Không mặc định DETECTED** khi chưa có bằng chứng thật trong output. Timeout/lỗi tool phải được nêu rõ (không giả vờ "sạch").
- Phát hiện lỗi → chỉ rõ **công đoạn** (Input / Request / Output / Parser / Chấm checklist / DB / Frontend) rồi mới sửa.
- Có bug cần sửa → **thêm regression test** cho đúng bug; chạy `manage.py test analyzer` (hiện 112 test) phải pass; `manage.py check` phải sạch.

## GOTCHAS ĐÃ BIẾT
- **dalfox trên Kali là v3.3.0** (viết lại): dùng `--cookies` (số nhiều), `-S/--silence`, `--workers`, `--timeout`, **nhiều URL truyền positional** (`dalfox url <t1> <t2>`); KHÔNG có `--skip-bav/--no-color/--worker/--delay/dalfox file` (gây lỗi `unexpected argument`).
- **commix là POST** với DVWA exec → cần `--data`; checklist tự dò form POST (`_post_form_data`). commix v4 chạy **chậm qua mạng lab** → dễ timeout (đang cần tăng tốc).
- **Server Kali guard nhận biết dấu nháy:** URL có `&` (`?id=1&Submit=Submit`) hay danh sách nhiều dòng nằm TRONG dấu nháy là dữ liệu hợp lệ; ngoài dấu nháy mới là cú pháp shell bị chặn. Thay-thế-lệnh (`` ` ``/`$(`/`${`) bị chặn kể cả trong nháy.
- **Phân biệt URL:** Backend/agent/engine dùng loopback `127.0.0.1`; Kali quét dùng `_to_kali_url` ánh xạ theo cổng (`KALI_LAB_MAP`).

## FILE/SCRIPT HỮU ÍCH
- Lõi checklist: `analyzer/kali/checklist.py`; wiring: `analyzer/views.py`; server Kali: `kali_vm/server.py`.
- Script kiểm chứng thật 1 mục (scratch, NGOÀI repo): `D:\_rp\real_one.py <item_id>` (item_id: `sqli|xss_reflected|cmd_injection|missing_headers|cookie_flags|known_vulns|server_misconfig`). Nếu `D:\_rp` không còn, tái tạo theo mô tả ở PROJECT_CONTEXT mục 12.

## CẬP NHẬT NGỮ CẢNH
- Khi hoàn thành/đổi hướng đáng kể, **cập nhật `PROJECT_CONTEXT.md`** (mục 5/6/7/10/11) để phiên sau tiếp tục chính xác.
