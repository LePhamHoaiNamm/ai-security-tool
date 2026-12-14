<?php
/**
 * Kịch bản 03 (PHP - Vulnerable): Local File Inclusion (LFI) + Server-Side Request Forgery (SSRF)
 * Mức độ dự kiến: High (LFI / Path Traversal), High (SSRF)
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('Test fixture only');
}

function demo_load_template_vulnerable(): void {
    $page = $_GET['page'] ?? 'home.php';

    // Lỗ hổng High (A01:2021): Include trực tiếp đường dẫn từ $_GET không kiểm tra whitelist/basename
    include("templates/" . $page);
}

function demo_fetch_webhook_vulnerable(): string {
    $targetUrl = $_GET['url'] ?? '';

    // Lỗ hổng High (A10:2021): Gửi request ra URL tùy ý do người dùng nhập (có thể đọc metadata nội bộ)
    $body = file_get_contents($targetUrl);
    return (string)$body;
}
