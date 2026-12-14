<?php
/**
 * Kịch bản 03 (PHP - Fixed): Đã khắc phục Local File Inclusion (LFI) và SSRF.
 * Biện pháp áp dụng:
 *   1. Ánh xạ tên trang qua switch/whitelist cố định, không ghép biến người dùng vào đường dẫn include().
 *   2. Giới hạn yêu cầu HTTP ngoài qua danh sách endpoint được duyệt sẵn (allowlist), chặn IP nội bộ.
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('Test fixture only');
}

function demo_load_template_fixed(): void {
    $page = basename((string)($_GET['page'] ?? 'home'));

    // Đã vá High (LFI): Chỉ include đường dẫn hằng định trong danh sách trắng
    switch ($page) {
        case 'home':
            include __DIR__ . '/templates/home.php';
            break;
        case 'about':
            include __DIR__ . '/templates/about.php';
            break;
        default:
            http_response_code(404);
            echo 'Trang không tồn tại.';
            break;
    }
}

function demo_fetch_webhook_fixed(): string {
    $service = (string)($_GET['service'] ?? 'status');

    // Đã vá High (SSRF): Chỉ gọi tới các URL cố định nằm trong danh sách tin cậy
    switch ($service) {
        case 'status':
            $safeEndpoint = 'https://api.example.com/v1/status';
            break;
        case 'catalog':
            $safeEndpoint = 'https://api.example.com/v1/catalog';
            break;
        default:
            throw new InvalidArgumentException('Dịch vụ không thuộc danh sách cho phép.');
    }

    $ctx = stream_context_create(['http' => ['timeout' => 5]]);
    $body = @file_get_contents($safeEndpoint, false, $ctx);
    return $body !== false ? $body : '';
}
