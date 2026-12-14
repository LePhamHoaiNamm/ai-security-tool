<?php
/**
 * Kịch bản 04 (PHP - Fixed): Đã khắc phục Reflected XSS và PHP Object Injection (unserialize).
 * Biện pháp áp dụng:
 *   1. Mã hóa đầu ra HTML bằng htmlspecialchars(..., ENT_QUOTES, 'UTF-8').
 *   2. Thay thế unserialize() bằng json_decode() chỉ giải mã dữ liệu cấu trúc thuần túy.
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('Test fixture only');
}

function demo_search_greeting_fixed(): void {
    $keyword = (string)($_GET['q'] ?? '');

    // Đã vá High (Reflected XSS): Escape toàn bộ ký tự đặc biệt HTML trước khi xuất
    echo "<div class='search-title'>Kết quả tìm kiếm cho: " . htmlspecialchars($keyword, ENT_QUOTES, 'UTF-8') . "</div>";
}

function demo_restore_preferences_fixed(): array {
    $rawCookie = (string)($_COOKIE['user_prefs'] ?? '{}');

    // Đã vá High (Object Injection): Dùng json_decode() thay cho unserialize()
    $decoded = json_decode($rawCookie, true);
    if (!is_array($decoded)) {
        return ['theme' => 'light', 'lang' => 'vi'];
    }
    return [
        'theme' => in_array($decoded['theme'] ?? '', ['light', 'dark'], true) ? $decoded['theme'] : 'light',
        'lang'  => in_array($decoded['lang'] ?? '', ['vi', 'en'], true) ? $decoded['lang'] : 'vi',
    ];
}
