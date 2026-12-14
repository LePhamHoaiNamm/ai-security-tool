<?php
// Sao chép file này thành config.php và điền Groq API Key của bạn.
// Lấy API Key miễn phí tại: https://console.groq.com/keys

if (!defined('GROQ_API_KEY')) {
    define('GROQ_API_KEY', 'YOUR_GROQ_API_KEY_HERE');
}
if (!defined('GROQ_API_URL')) {
    define('GROQ_API_URL', 'https://api.groq.com/openai/v1/chat/completions');
}

// KẾT NỐI DATABASE (PDO) — bỏ qua nếu file gọi chỉ cần nạp API key / phân tích offline (vd analyzer.php, benchmark.php)
if (!defined('CONFIG_NO_DB') && !isset($pdo)) {
    try {
        $pdo = new PDO("mysql:host=127.0.0.1;port=3306;dbname=ai-security-tool;charset=utf8mb4", "root", "");
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    } catch (PDOException $e) {
        die("Lỗi kết nối CSDL: " . $e->getMessage());
    }
}
