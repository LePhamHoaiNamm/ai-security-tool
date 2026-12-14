# AI Security Tool — Ứng Dụng Phân Tích Kiểm Tra Bảo Mật Website Bằng AI

![PHP](https://img.shields.io/badge/PHP-8.0%2B-777BB4?style=flat-square&logo=php&logoColor=white)
![MySQL](https://img.shields.io/badge/MySQL%20%2F%20MariaDB-PDO-4479A1?style=flat-square&logo=mysql&logoColor=white)
![Bootstrap](https://img.shields.io/badge/Bootstrap-5.3-7952B3?style=flat-square&logo=bootstrap&logoColor=white)
![Groq AI](https://img.shields.io/badge/LLM-Groq%20API-F55036?style=flat-square)
![OWASP](https://img.shields.io/badge/Standard-OWASP%20Top%2010-000000?style=flat-square)

Giải pháp hỗ trợ lập trình viên (đặc biệt là **Vibecoder** — người phát triển ứng dụng với sự hỗ trợ của AI) rà soát và phát hiện sớm các lỗ hổng bảo mật ứng dụng web theo chuẩn **OWASP Top 10** trước khi triển khai thực tế.

Hệ thống áp dụng **kiến trúc lai 2 lớp**: kết hợp **Lớp 1** (bộ lọc tĩnh đa ngôn ngữ, chữ ký Regex & 2 tập dữ liệu quốc tế *CSIC 2010* và *OWASP Web Application Payloads*) với **Lớp 2** (suy luận mô hình ngôn ngữ lớn qua **Groq API**) để giảm báo động giả, giải thích chi tiết nguyên nhân và tự động đề xuất mã nguồn đã vá an toàn.

![Dashboard Preview](anhdash.jpg)

---

## Mục lục

1. [Tính năng chính](#1-tính-năng-chính)
2. [Kiến trúc hệ thống & Công nghệ](#2-kiến-trúc-hệ-thống--công-nghệ)
3. [Cấu trúc thư mục dự án](#3-cấu-trúc-thư-mục-dự-án)
4. [Yêu cầu hệ thống](#4-yêu-cầu-hệ-thống)
5. [Hướng dẫn cài đặt](#5-hướng-dẫn-cài-đặt)
6. [Hướng dẫn sử dụng](#6-hướng-dẫn-sử-dụng)
7. [Đánh giá mô hình (Benchmark)](#7-đánh-giá-mô-hình-benchmark)
8. [Xử lý sự cố thường gặp](#8-xử-lý-sự-cố-thường-gặp)
9. [Lưu ý bảo mật & Miễn trừ trách nhiệm](#9-lưu-ý-bảo-mật--miễn-trừ-trách-nhiệm)
10. [Thông tin đồ án](#10-thông-tin-đồ-án)

---

## 1. Tính năng chính

### Phân tích tĩnh đa ngôn ngữ (SAST)
- Hỗ trợ kéo thả **cả thư mục dự án** (quét đệ quy theo từng batch JSON, vượt qua giới hạn `max_file_uploads=20` của PHP), tệp **`.zip`** (tự giải nén bằng `lib/SimpleZip.php`, không cần bật `php_zip.dll`), hoặc **file mã nguồn lẻ**.
- Quét tối đa **500 file / 30MB** mỗi lượt, tự động bỏ qua thư mục phụ thuộc/build (`node_modules`, `vendor`, `.git`, `dist`, `build`...) và file nén/minified.
- Nhận diện đa ngôn ngữ: **PHP, JavaScript/TypeScript, React/Vue/HTML, Python, Java/Kotlin/JSP, C/C++, C#/.NET, Go, Rust, Ruby, SQL, Shell, `.env`, Dockerfile...**
- Tùy chọn bật/tắt **AI Lớp 2** (tắt để chạy siêu tốc 100% offline bằng Lớp 1).
- Lọc nhanh kết quả theo mức độ (*Nghiêm trọng / Cao / Trung bình / Thấp*) hoặc từ khóa, kèm nút **Copy** mã vá an toàn.

### Phân tích động kết hợp Dataset & AI (DAST)
- Kiểm thử lỗ hổng thực tế trên ứng dụng web chạy cục bộ (`localhost` / `127.0.0.1`), chống lạm dụng quét trái phép ra ngoài Internet.
- Hỗ trợ cả **URL có tham số truy vấn** (VD: `?id=1`) lẫn **tự động phát hiện Form `GET`/`POST`** trên trang (VD: các bài tập của DVWA).
- Hỗ trợ nhập **Cookie phiên đăng nhập (`PHPSESSID`)** để kiểm thử các trang yêu cầu xác thực.
- Tích hợp 3 chế độ quét:
  - **Nhanh:** 4 payload cốt lõi (thuần Lớp 1 Offline, không tốn API AI).
  - **Tiêu chuẩn:** 8 payload đa dạng (Lớp 1 Dataset + AI Lớp 2).
  - **Chuyên sâu:** 16 payload từ `WEB_APPLICATION_PAYLOADS.jsonl` & `csic_database.csv` (Lớp 1 + AI Lớp 2).

### Kiểm tra HTTP Security Headers & SSL/TLS (OWASP A02 & A05)
- Kiểm tra thụ động (Passive Audit) cho cả website HTTPS công khai lẫn máy chủ local.
- Đánh giá đầy đủ: **HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, CORS, Cookie Flags (`Secure`, `HttpOnly`, `SameSite`)**, và cảnh báo rò rỉ thông tin `Server` / `X-Powered-By`.
- Phân tích chứng chỉ **SSL/TLS**: tên miền (CN/SAN), nhà phát hành (Issuer), hạn hiệu lực, giao thức TLS, Cipher, thuật toán chữ ký và độ dài khóa.
- Chấm điểm bảo mật **0–100 (Hạng A+ đến F)** kèm mẫu cấu hình **`.htaccess`** sẵn sàng sao chép cho Apache/XAMPP.

### Dashboard, Quản lý Lỗ hổng & Xuất Báo cáo (Zero-Dependency)
- **Dashboard tổng quan:** Thẻ KPI đồng bộ số liệu, bảng danh sách lỗ hổng mới nhất, biểu đồ Donut phân bố mức độ (Chart.js), thẻ kết quả Benchmark gần nhất và hệ thống chuông thông báo chưa đọc.
- **Trung tâm Báo cáo (`reports.php`):** Tìm kiếm, lọc theo loại quét, chọn nhiều lượt quét để xuất **PDF** (Unicode tiếng Việt chuẩn nhờ `lib/SimplePdfWriter.php`), **Word `.docx`** (`lib/SimpleDocxWriter.php`), hoặc **HTML xem trước & in ấn** — hoàn toàn bằng PHP thuần, **không cần cài Composer hay npm**.
- **Giao diện Responsive đa thiết bị:** Tối ưu hiển thị trên Desktop, Tablet và Mobile (Sidebar dạng Drawer có nút mở menu trên màn hình `< 992px`, lưới KPI thích ứng, bảng cuộn mượt, khung mã nguồn chống đè nút Copy).

---

## 2. Kiến trúc hệ thống & Công nghệ

### Sơ đồ kiến trúc phân tích lai 2 lớp

```mermaid
flowchart LR
    A["Người dùng<br/>(Desktop / Tablet / Mobile)"] --> B["Giao diện Web PHP + Bootstrap 5<br/>(scan.php / dashboard.php / reports.php)"]
    B --> C1["SAST<br/>(sast_handler.php)"]
    B --> C2["DAST<br/>(dast_handler.php)"]
    B --> C3["Headers & SSL<br/>(headers_ssl_handler.php)"]

    C1 --> L1["Lớp 1: Bộ lọc tĩnh & Dataset<br/>Regex đa ngôn ngữ + CSIC 2010 + OWASP JSONL"]
    C2 --> L1
    C3 --> HS["HeaderSslScanner<br/>(cURL + OpenSSL)"]

    L1 -->|Nghi vấn / Cần phân tích sâu| L2["Lớp 2: LLM Groq API<br/>(gpt-oss-120b → gpt-oss-20b → qwen3.8-27b)"]
    L1 -->|Chế độ Offline / Khớp chắc chắn| DB[("MySQL / MariaDB<br/>scan_history")]
    L2 --> DB
    HS --> DB

    DB --> R["ReportBuilder<br/>Xuất PDF / Word (.docx) / HTML"]
```

### Công nghệ sử dụng

| Thành phần | Công nghệ / Thư viện |
| :--- | :--- |
| **Backend** | PHP 8.0+ (thuần, PDO Prepared Statements, CSRF Protection) |
| **Cơ sở dữ liệu** | MySQL / MariaDB (XAMPP) |
| **Frontend** | HTML5, CSS3 (`assets/css/responsive.css`), Bootstrap 5, Bootstrap Icons, Chart.js, AOS |
| **AI / LLM** | Groq API (tự động dự phòng giữa các model: `openai/gpt-oss-120b` → `openai/gpt-oss-20b` → `qwen/qwen3.8-27b`) |
| **Dataset chuẩn** | `dataset/csic_database.csv` (CSIC 2010 — 17 cột) và `dataset/WEB_APPLICATION_PAYLOADS.jsonl` (499 payload OWASP) |
| **Xuất báo cáo & Nén** | Thư viện PHP thuần tự xây dựng trong `lib/`: `SimplePdfWriter.php`, `SimpleDocxWriter.php`, `SimpleZip.php`, `ReportBuilder.php` |

---

## 3. Cấu trúc thư mục dự án

```text
ai-security-tool/
├── assets/
│   └── css/
│       └── responsive.css           # CSS tối ưu Responsive cho Desktop / Tablet / Mobile
├── dataset/
│   ├── csic_database.csv            # Tập dữ liệu HTTP CSIC 2010 (Normal & Anomalous)
│   └── WEB_APPLICATION_PAYLOADS.jsonl # Tập payload kiểm thử ứng dụng web (SQLi, XSS, CMDi, LFI...)
├── lib/
│   ├── HeaderSslScanner.php         # Module kiểm tra HTTP Security Headers & chứng chỉ SSL/TLS
│   ├── ReportBuilder.php            # Tổng hợp dữ liệu báo cáo (PDF / DOCX / HTML in ấn)
│   ├── SimpleDocxWriter.php         # Bộ sinh file Word (.docx) PHP thuần hỗ trợ UTF-8
│   ├── SimplePdfWriter.php          # Bộ sinh file PDF 1.4 PHP thuần nhúng TrueType Unicode
│   └── SimpleZip.php                # Bộ đọc/ghi file ZIP PHP thuần (dùng zlib)
├── index.php                        # Trang chủ giới thiệu (Landing Page)
├── login.php / register.php         # Đăng nhập / Đăng ký tài khoản
├── logout.php                       # Đăng xuất phiên làm việc
├── layout.php                       # Khung giao diện chung (Sidebar Drawer, Topbar, Thông báo)
├── dashboard.php                    # Bảng điều khiển KPI, biểu đồ mức độ & Benchmark gần nhất
├── scan.php                         # Giao diện trung tâm quét SAST / DAST / Headers & SSL
├── sast_handler.php                 # Endpoint xử lý SAST (Batch JSON, ZIP, File lẻ)
├── dast_handler.php                 # Endpoint xử lý DAST (Dataset Lớp 1 + AI Lớp 2)
├── headers_ssl_handler.php          # Endpoint xử lý kiểm tra HTTP Headers & SSL/TLS
├── analyzer.php                     # Lõi phân tích tĩnh đa ngôn ngữ, nạp Dataset & gọi Groq API
├── vulnerabilities.php              # Danh sách chi tiết lỗ hổng, phân trang & mã vá lỗi
├── reports.php                      # Trung tâm quản lý & xuất báo cáo theo bộ lọc / chọn nhiều mục
├── export_report.php                # Endpoint tải xuống báo cáo PDF / DOCX / HTML
├── history.php                      # Lịch sử 50 phiên quét gần nhất
├── benchmark.php                    # Đánh giá Precision / Recall / F1 / Confusion Matrix trên CSIC 2010
├── benchmark_last.json              # Lưu kết quả lần chạy Benchmark gần nhất cho Dashboard
├── profile.php / changepassword.php # Hồ sơ cá nhân & đổi mật khẩu
├── db.php                           # Kết nối PDO, hàm CSRF & tự đồng bộ schema bảng scan_history
├── config.example.php               # File cấu hình mẫu (copy thành config.php)
├── ai-security-tool.sql             # File dump CSDL (cấu trúc bảng & dữ liệu mẫu)
└── README.md                        # Tài liệu hướng dẫn cài đặt & sử dụng
```

> **Ghi chú:** Các file `convert_payloads.php` và `_dataset_check.php` là công cụ tiện ích hỗ trợ kiểm tra/chuyển đổi dataset trong quá trình phát triển, không bắt buộc khi vận hành.

---

## 4. Yêu cầu hệ thống

- **Môi trường máy chủ cục bộ:** XAMPP (khuyến nghị bản PHP **8.0** trở lên) hoặc Laragon / Apache + MySQL/MariaDB.
- **PHP Extensions cần bật** trong `php.ini` (đa số đã bật sẵn trong XAMPP):
  - `pdo_mysql` (kết nối MySQL/MariaDB)
  - `curl` (gọi Groq API, quét DAST và HTTP Headers)
  - `openssl` (kiểm tra chứng chỉ SSL/TLS)
  - `mbstring` (xử lý chuỗi UTF-8 tiếng Việt & tạo PDF)
  - `dom` (tự động nhận diện Form HTML trong DAST)
  - `zlib` (đọc/ghi file `.zip` và `.docx` qua `lib/SimpleZip.php`)
- **Cấu hình khuyến nghị trong `php.ini`** (nếu quét dự án lớn):
  ```ini
  upload_max_filesize = 32M
  post_max_size = 32M
  max_execution_time = 300
  ```
- **Font chữ cho xuất PDF tiếng Việt:**
  - Trên **Windows**, hệ thống tự nhận diện font có sẵn (`arial.ttf`, `tahoma.ttf`, `segoeui.ttf`, `consola.ttf` trong `C:/Windows/Fonts/`).
  - Trên **Linux**, cần cài gói `fonts-dejavu-core` hoặc `fonts-liberation`. Nếu không tìm thấy font TTF, hệ thống tự fallback sang giao diện HTML in ấn (có thể lưu PDF bằng `Ctrl + P`).
- **Groq API Key:** Đăng ký miễn phí tại [Groq Console](https://console.groq.com/keys) để dùng phân tích AI Lớp 2 (nếu chưa có key, hệ thống vẫn chạy được chế độ quét Lớp 1 Offline).

---

## 5. Hướng dẫn cài đặt

### Bước 1: Tải mã nguồn vào thư mục web server
Sao chép (hoặc `git clone`) thư mục `ai-security-tool` vào thư mục `htdocs` của XAMPP:
```text
D:\xampp\xampp\htdocs\ai-security-tool
```
*(hoặc `C:\xampp\htdocs\ai-security-tool` tùy nơi bạn cài XAMPP).*

### Bước 2: Khởi động Apache và MySQL
Mở **XAMPP Control Panel** và nhấn **Start** ở cả 2 dịch vụ **Apache** và **MySQL**.

### Bước 3: Khởi tạo cơ sở dữ liệu
1. Mở trình duyệt và truy cập phpMyAdmin: `http://localhost/phpmyadmin`
2. Nhấn **New (Mới)** → tạo cơ sở dữ liệu tên **`ai-security-tool`** với bảng mã `utf8mb4_unicode_ci`.
3. Chọn database `ai-security-tool` vừa tạo → chọn tab **Import (Nhập)** → chọn file **`ai-security-tool.sql`** trong thư mục dự án → nhấn **Import**.
4. Kiểm tra thấy đã có 2 bảng:
   - `users` (có sẵn tài khoản mẫu `admin` / `123456`)
   - `scan_history` (chứa dữ liệu quét mẫu; `db.php` sẽ tự động nâng cấp `scan_type` lên `VARCHAR(30)` và `details` lên `LONGTEXT` ngay trong phiên quét mới đầu tiên).

### Bước 4: Cấu hình API Key & kết nối CSDL
1. Nếu chưa có file `config.php`, sao chép `config.example.php` thành `config.php`.
2. Mở `config.php` và điền Groq API Key của bạn:
   ```php
   define('GROQ_API_KEY', 'gsk_xxxxxxxxxxxxxxxxxxxxxxxxxxxx');
   ```
3. Kiểm tra lại thông tin kết nối MySQL trong cả `config.php` và `db.php` nếu máy bạn đổi cổng (VD: `3307`) hoặc đặt mật khẩu cho `root`:
   ```php
   $host = "127.0.0.1";
   $dbname = "ai-security-tool";
   $username = "root";
   $password = "";
   ```

### Bước 5: Kiểm tra tập dữ liệu (Dataset)
Đảm bảo trong thư mục `dataset/` có đủ 2 tệp:
- `dataset/WEB_APPLICATION_PAYLOADS.jsonl`
- `dataset/csic_database.csv`

### Bước 6: Truy cập ứng dụng
Mở trình duyệt và truy cập:
```text
http://localhost/ai-security-tool/
```
Nhấn **Đăng nhập** (tài khoản mẫu `admin` / `123456` có sẵn trong `ai-security-tool.sql`) hoặc chọn **Đăng ký** để tạo tài khoản mới.

---

## 6. Hướng dẫn sử dụng

### 6.1. Quét mã nguồn tĩnh (SAST)
1. Vào menu **Quét bảo mật** → chọn tab **Phân tích tĩnh SAST**.
2. Kéo thả **cả thư mục dự án**, file **`.zip`**, hoặc nhấn **Chọn cả Thư mục** / **Chọn File / Nhiều File / ZIP**.
   - *Lưu ý trên điện thoại:* Trình duyệt di động thường không hỗ trợ chọn thư mục (`webkitdirectory`), hãy chọn file lẻ hoặc nén dự án thành `.zip`.
3. Bật công tắc **AI (Groq)** nếu muốn AI phân tích sâu và viết lại mã vá lỗi (tắt để chạy thuần Lớp 1 Offline).
4. Nhấn **Bắt đầu phân tích toàn bộ mã nguồn** → xem danh sách lỗ hổng, lọc theo mức độ, nhấn **Copy** để lấy mã đã vá hoặc xuất ngay báo cáo **PDF / Word**.

### 6.2. Quét lỗ hổng động (DAST) — Ví dụ với DVWA trên Localhost
1. Mở ứng dụng mục tiêu trên máy cục bộ (VD: `http://localhost/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit` hoặc trang chứa Form như `/dvwa/vulnerabilities/exec/`).
2. Nếu ứng dụng yêu cầu đăng nhập (như DVWA): mở **DevTools (`F12`) → Application → Cookies → `http://localhost`** → sao chép giá trị **`PHPSESSID`** (hoặc chuỗi `PHPSESSID=...; security=low`).
3. Vào tab **Phân tích động DAST**, dán URL mục tiêu, dán Cookie, chọn chế độ (*Nhanh / Tiêu chuẩn / Chuyên sâu*) và nhấn **Bắt đầu tấn công thử nghiệm**.

### 6.3. Kiểm tra HTTP Security Headers & SSL/TLS
1. Chọn tab **HTTP Security Headers & SSL**.
2. Nhập URL website cần kiểm tra (VD: `https://example.com` hoặc `http://localhost/ai-security-tool/`).
3. Nhấn **Bắt đầu kiểm tra** → xem xếp hạng (`A+`–`F`), chi tiết chứng chỉ SSL/TLS, bảng trạng thái từng Header và sao chép mẫu cấu hình **`.htaccess`** ở cuối trang.

### 6.4. Quản lý lỗ hổng & Xuất báo cáo PDF / Word
- Vào mục **Lỗ hổng** (`vulnerabilities.php`) để xem chi tiết lỗ hổng theo từng phiên quét kèm mã vá lỗi.
- Vào mục **Báo cáo** (`reports.php`) để lọc theo loại (*SAST / DAST / Headers & SSL*), tìm theo tên dự án/URL, hoặc **tick chọn nhiều lượt quét** để xuất gộp 1 file **PDF** / **Word (`.docx`)** / **Xem trước in**.

---

## 7. Đánh giá mô hình (Benchmark)

Truy cập mục **Benchmark** trên thanh menu (hoặc mở trực tiếp với tham số số lượng mẫu `n`):
- `benchmark.php?n=20` — Chạy 20 mẫu cân bằng (10 Anomalous + 10 Normal, đã khử trùng lặp) để so sánh đầy đủ **Lớp 1 (Regex/Dataset)**, **Lớp 2 (AI Groq)** và **Kiến trúc Lai (Lớp 1 + Lớp 2)** kèm bảng đối chiếu chi tiết từng mẫu.
- `benchmark.php?n=200` hoặc `benchmark.php?n=1000` — Đánh giá nhanh tốc độ và độ phủ của Lớp 1 trên quy mô lớn.

Kết quả mỗi lần chạy được lưu tự động vào `benchmark_last.json` để hiển thị trên **Dashboard** mà không cần chạy lại. Ví dụ kết quả Lớp 1 trên 200 mẫu CSIC 2010 độc nhất (100 Anomalous + 100 Normal):

| Phương pháp | Tập mẫu | Precision | Recall | F1-Score | Accuracy |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Lớp 1 (Regex / Dataset)** | 200 mẫu (CSIC 2010) | **94.6%** | 35.0% | 51.1% | 66.5% |

> Lớp 1 đạt độ chính xác (Precision) rất cao (**94.6%**, chỉ 2 False Positive), trong khi các mẫu tấn công tinh vi/biến thể sẽ được chuyển lên **Lớp 2 (AI Groq)** nhằm nâng mạnh Recall và F1-Score ở Kiến trúc Lai (chạy `benchmark.php?n=20` để xem bảng đối chiếu trực tiếp).

---

## 8. Xử lý sự cố thường gặp

| Lỗi gặp phải | Nguyên nhân & Cách khắc phục |
| :--- | :--- |
| `Lỗi kết nối CSDL` | Kiểm tra MySQL trong XAMPP đã Start chưa; kiểm tra tên DB `ai-security-tool` đã được tạo và import từ `ai-security-tool.sql` chưa; đối chiếu lại cổng (`3306`/`3307`) và user/password trong `db.php` & `config.php`. |
| AI báo lỗi `401` hoặc `429` | `401`: API Key trong `config.php` sai hoặc hết hạn → tạo key mới trên Groq Console.<br>`429`: Vượt hạn mức TPM → hệ thống tự chuyển sang model dự phòng hoặc fallback sang kết quả phân tích tĩnh Lớp 1. |
| DAST quét DVWA báo chuyển hướng `login.php` | Chưa nhập Cookie `PHPSESSID` hoặc phiên DVWA đã hết hạn → đăng nhập lại DVWA và copy lại giá trị `PHPSESSID` mới. |
| Xuất PDF bị chuyển sang giao diện HTML in ấn | Không tìm thấy font TrueType Unicode trên hệ thống (thường gặp trên Linux chưa cài `fonts-dejavu-core`) → nhấn nút **In báo cáo** (`Ctrl + P` → *Save as PDF*) hoặc cài thêm gói font TTF. |
| Upload thư mục hoặc file ZIP lớn bị lỗi | Kiểm tra `upload_max_filesize` và `post_max_size` trong `php.ini` (>= `32M`), sau đó khởi động lại Apache. |

---

## 9. Lưu ý bảo mật & Miễn trừ trách nhiệm

- **Mục đích sử dụng:** Công cụ được xây dựng phục vụ **học tập, nghiên cứu đồ án và kiểm thử bảo mật trên hệ thống do chính bạn sở hữu hoặc được cấp phép bằng văn bản**. Không sử dụng chức năng DAST để tấn công hệ thống của bên thứ ba.
- **Cơ chế an toàn tích hợp sẵn:**
  - `dast_handler.php` chỉ cho phép quét mục tiêu `localhost` / `127.0.0.1`.
  - `lib/HeaderSslScanner.php` chặn các địa chỉ cloud metadata nội bộ (`169.254.169.254`, `metadata.google.internal`) phòng ngừa SSRF.
  - Các biểu mẫu nhạy cảm và endpoint quét đều áp dụng xác thực phiên và kiểm tra **CSRF Token** (`csrf_token()` / `csrf_check()`).
- **Giới hạn phiên bản đồ án:** Tài khoản trong `login.php` / `register.php` / `changepassword.php` hiện lưu mật khẩu dạng plain-text để thuận tiện kiểm thử đồ án. Nếu triển khai ra môi trường thực tế (Production), bắt buộc nâng cấp sang `password_hash()` và `password_verify()`, cấu hình HTTPS và không lưu API Key trực tiếp trong mã nguồn.

---

## 10. Thông tin đồ án

- **Đề tài:** Ứng Dụng Phân Tích Kiểm Tra Bảo Mật Hệ Thống Website Bằng AI
- **Sinh viên thực hiện:** *(Lê Phạm Hoài Nam & 235748010110034)*
- **Giảng viên hướng dẫn:** *(Điền tên GVHD)*
- **Năm thực hiện:** 2026
