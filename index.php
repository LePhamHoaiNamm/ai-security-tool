<?php
// Trang chủ giới thiệu sản phẩm
session_start();
if (isset($_SESSION['user_id'])) {
    header("Location: dashboard.php");
    exit;
}
?>
<!DOCTYPE html>
<html lang="vi" data-bs-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Ứng Dụng Phân Tích Kiểm Tra Bảo Mật Website Bằng AI</title>
    
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.8/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
    <link href="https://fonts.googleapis.com/css2?family=Poppins:wght@300;400;600;700&display=swap" rel="stylesheet">
    <link href="https://unpkg.com/aos@2.3.1/dist/aos.css" rel="stylesheet">

    <style>
        :root {
            --primary-color: #6366f1;
            --secondary-color: #8b5cf6;
            --accent-color: #06b6d4;
            --dark-bg: #0f172a;
            --card-bg: rgba(30, 41, 59, 0.7);
        }
        body { font-family: 'Poppins', sans-serif; background-color: var(--dark-bg); color: #e2e8f0; overflow-x: hidden; }
        .bg-gradient-hero { background: radial-gradient(circle at top right, rgba(99, 102, 241, 0.2), transparent 50%), radial-gradient(circle at bottom left, rgba(139, 92, 246, 0.2), transparent 50%); }
        .navbar { background: rgba(15, 23, 42, 0.8); backdrop-filter: blur(10px); border-bottom: 1px solid rgba(255,255,255,0.1); }
        .navbar-brand { font-weight: 700; font-size: 1.3rem; color: #fff !important; }
        .navbar-brand i { color: var(--primary-color); margin-right: 10px; }
        .nav-link { color: #cbd5e1 !important; font-weight: 500; transition: 0.3s; }
        .nav-link:hover { color: var(--primary-color) !important; }
        .hero { padding: 150px 0 100px; position: relative; }
        
        /* CHỈNH SỬA TIÊU ĐỀ LỚN */
        .hero-title { font-size: 3rem; font-weight: 700; line-height: 1.3; background: linear-gradient(to right, #fff, var(--accent-color)); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
        .hero-subtitle { font-size: 1.1rem; color: #94a3b8; max-width: 700px; margin: 20px auto; }
        
        .btn-primary-custom { background: linear-gradient(135deg, var(--primary-color), var(--secondary-color)); border: none; padding: 12px 30px; font-weight: 600; border-radius: 50px; box-shadow: 0 4px 15px rgba(99, 102, 241, 0.4); transition: 0.3s; }
        .btn-primary-custom:hover { transform: translateY(-3px); box-shadow: 0 8px 25px rgba(99, 102, 241, 0.6); }
        .feature-card { background: var(--card-bg); backdrop-filter: blur(10px); border: 1px solid rgba(255,255,255,0.1); border-radius: 20px; padding: 30px; height: 100%; transition: 0.3s; }
        .feature-card:hover { transform: translateY(-10px); border-color: var(--primary-color); box-shadow: 0 10px 30px rgba(99, 102, 241, 0.2); }
        .icon-box { width: 60px; height: 60px; border-radius: 15px; background: rgba(99, 102, 241, 0.2); display: flex; align-items: center; justify-content: center; font-size: 1.8rem; color: var(--primary-color); margin-bottom: 20px; }
        .section-title { text-align: center; margin-bottom: 60px; }
        .section-title h2 { font-weight: 700; font-size: 2.5rem; }
        .section-title p { color: #94a3b8; }
        footer { background: rgba(15, 23, 42, 0.9); border-top: 1px solid rgba(255,255,255,0.1); padding: 40px 0; margin-top: 80px; }
    </style>
</head>
<body>

    <!-- Navbar -->
    <nav class="navbar navbar-expand-lg fixed-top">
        <div class="container">
            <a class="navbar-brand" href="#"><i class="fa-solid fa-shield-halved"></i> AI Security Tool</a>
            <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navbarNav">
                <span class="navbar-toggler-icon"></span>
            </button>
            <div class="collapse navbar-collapse" id="navbarNav">
                <ul class="navbar-nav ms-auto align-items-center">
                    <li class="nav-item"><a class="nav-link" href="#features">Tính năng</a></li>
                    <li class="nav-item"><a class="nav-link" href="#how-it-works">Quy trình</a></li>
                    <li class="nav-item"><a class="nav-link" href="#faq">Hỏi đáp</a></li>
                    <li class="nav-item ms-3">
                        <a href="login.php" class="btn btn-outline-light rounded-pill px-4">Đăng nhập</a>
                    </li>
                    <li class="nav-item ms-2">
                        <a href="register.php" class="btn btn-primary-custom text-white">Đăng ký</a>
                    </li>
                </ul>
            </div>
        </div>
    </nav>

    <!-- Hero Section -->
    <section class="hero bg-gradient-hero text-center">
        <div class="container" data-aos="fade-up">
            <span class="badge bg-primary bg-opacity-25 text-primary mb-3 px-3 py-2 rounded-pill">HỆ THỐNG AI TRỰC TUYẾN</span>
            
            <h1 class="hero-title">Ứng Dụng Phân Tích Kiểm Tra Bảo Mật<br>Hệ Thống Website Bằng AI</h1>
            
            <p class="hero-subtitle">
                Giải pháp hỗ trợ đắc lực cho các lập trình viên (đặc biệt là Vibecoder). Tự động phát hiện lỗ hổng OWASP Top 10 thông qua Phân tích tĩnh (SAST) và Phân tích động (DAST), kết hợp Trí tuệ Nhân tạo (AI) để đưa ra cảnh báo và gợi ý mã vá lỗi an toàn chỉ trong vài giây.
            </p>
            
            <div class="mt-4">
                <a href="login.php" class="btn btn-primary-custom btn-lg text-white me-2">Trải nghiệm ngay <i class="fa-solid fa-arrow-right ms-2"></i></a>
                <a href="#features" class="btn btn-outline-light btn-lg rounded-pill px-4">Tìm hiểu thêm</a>
            </div>
            
            <!-- Ảnh Demo Dashboard -->
            <div class="mt-5" data-aos="fade-up" data-aos-delay="200">
                <img src="anhdash.jpg" class="img-fluid rounded-4 shadow-lg border border-secondary" alt="Dashboard Preview">
            </div>
        </div>
    </section>

    <!-- Features Section -->
    <section id="features" class="py-5">
        <div class="container">
            <div class="section-title" data-aos="fade-up">
                <h2>Chức năng cốt lõi</h2>
                <p>Đáp ứng quy trình kiểm thử bảo mật chuẩn quốc tế</p>
            </div>
            <div class="row g-4">
                <div class="col-md-4" data-aos="fade-up" data-aos-delay="100">
                    <div class="feature-card">
                        <div class="icon-box"><i class="fa-solid fa-file-code"></i></div>
                        <h4>Phân tích Tĩnh (SAST)</h4>
                        <p class="text-secondary">Tải lên mã nguồn (PHP), hệ thống sẽ kết hợp bộ lọc Regex và AI để phân tích ngữ cảnh, tìm ra các lỗ hổng như SQL Injection, XSS, Upload file...</p>
                    </div>
                </div>
                <div class="col-md-4" data-aos="fade-up" data-aos-delay="200">
                    <div class="feature-card">
                        <div class="icon-box"><i class="fa-solid fa-crosshairs"></i></div>
                        <h4>Phân tích Động (DAST)</h4>
                        <p class="text-secondary">Nhập URL mục tiêu, hệ thống tự động chèn Payload tấn công thử nghiệm và dùng AI phân tích phản hồi (Response) để kết luận website có bị lỗi hay không.</p>
                    </div>
                </div>
                <div class="col-md-4" data-aos="fade-up" data-aos-delay="300">
                    <div class="feature-card">
                        <div class="icon-box"><i class="fa-solid fa-wand-magic-sparkles"></i></div>
                        <h4>Đề xuất Giải pháp</h4>
                        <p class="text-secondary">Không chỉ dừng lại ở việc cảnh báo, AI sẽ tự động viết lại đoạn code đã được bảo mật (Prepared Statements, HTMLPurifier) để người dùng copy/paste.</p>
                    </div>
                </div>
            </div>
        </div>
    </section>

    <!-- How it works -->
    <section id="how-it-works" class="py-5 bg-dark bg-opacity-50">
        <div class="container">
            <div class="section-title" data-aos="fade-up">
                <h2>Quy trình hoạt động</h2>
                <p>Chỉ với 3 bước đơn giản</p>
            </div>
            <div class="row text-center g-4">
                <div class="col-md-4" data-aos="fade-right">
                    <div class="p-4">
                        <h1 class="display-4 text-primary fw-bold">01</h1>
                        <h5>Đầu vào (Input)</h5>
                        <p class="text-secondary">Tải lên tệp tin mã nguồn hoặc cung cấp đường dẫn (URL) của website cần kiểm tra.</p>
                    </div>
                </div>
                <div class="col-md-4" data-aos="fade-up">
                    <div class="p-4">
                        <h1 class="display-4 text-primary fw-bold">02</h1>
                        <h5>AI Phân tích</h5>
                        <p class="text-secondary">Hệ thống kết hợp PHP và API Groq (Llama 3) để phân tích mã nguồn và lưu lượng mạng.</p>
                    </div>
                </div>
                <div class="col-md-4" data-aos="fade-left">
                    <div class="p-4">
                        <h1 class="display-4 text-primary fw-bold">03</h1>
                        <h5>Đầu ra (Output)</h5>
                        <p class="text-secondary">Xem báo cáo lỗ hổng theo chuẩn OWASP và nhận ngay đoạn code đã được vá an toàn.</p>
                    </div>
                </div>
            </div>
        </div>
    </section>

    <!-- FAQ -->
    <section id="faq" class="py-5">
        <div class="container">
            <div class="section-title" data-aos="fade-up">
                <h2>Câu hỏi thường gặp</h2>
            </div>
            <div class="accordion" id="faqAccordion">
                <div class="accordion-item bg-transparent border-secondary">
                    <h2 class="accordion-header">
                        <button class="accordion-button bg-transparent text-white collapsed" type="button" data-bs-toggle="collapse" data-bs-target="#faq1">
                            Công cụ này hướng tới đối tượng nào?
                        </button>
                    </h2>
                    <div id="faq1" class="accordion-collapse collapse" data-bs-parent="#faqAccordion">
                        <div class="accordion-body text-secondary">
                            Hệ thống được thiết kế tối ưu cho các lập trình viên, đặc biệt là những người sử dụng AI để sinh code (Vibecoder), giúp họ rà soát lại mã nguồn trước khi đưa vào vận hành thực tế.
                        </div>
                    </div>
                </div>
                <div class="accordion-item bg-transparent border-secondary">
                    <h2 class="accordion-header">
                        <button class="accordion-button bg-transparent text-white collapsed" type="button" data-bs-toggle="collapse" data-bs-target="#faq2">
                            Hệ thống sử dụng công nghệ gì?
                        </button>
                    </h2>
                    <div id="faq2" class="accordion-collapse collapse" data-bs-parent="#faqAccordion">
                        <div class="accordion-body text-secondary">
                            Đồ án được phát triển bằng PHP (Backend), MySQL (Lưu trữ lịch sử) và tích hợp mô hình ngôn ngữ lớn (Llama 3) thông qua Groq API để phân tích chuyên sâu.
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </section>

    <!-- Footer -->
    <footer class="text-center">
        <div class="container">
            <p class="mb-0 text-secondary">© 2026 Ứng Dụng Phân Tích Kiểm Tra Bảo Mật Website Bằng AI.</p>
        </div>
    </footer>

    <!-- Scripts -->
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.8/dist/js/bootstrap.bundle.min.js"></script>
    <script src="https://unpkg.com/aos@2.3.1/dist/aos.js"></script>
    <script>
        AOS.init({ duration: 1000, once: true });
    </script>
</body>
</html>