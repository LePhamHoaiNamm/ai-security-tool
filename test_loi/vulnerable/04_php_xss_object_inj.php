<?php
/**
 * Kịch bản 04 (PHP - Vulnerable): Reflected XSS + PHP Object Injection (unserialize)
 * Mức độ dự kiến: High (Reflected XSS), High (Insecure Deserialization)
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('Test fixture only');
}

function demo_search_greeting_vulnerable(): void {
    $keyword = $_GET['q'] ?? '';

    // Lỗ hổng High (A03:2021): Xuất trực tiếp dữ liệu người dùng ra HTML mà không qua htmlspecialchars()
    echo "<div class='search-title'>Kết quả tìm kiếm cho: " . $keyword . "</div>";
}

function demo_restore_preferences_vulnerable() {
    $rawCookie = $_COOKIE['user_prefs'] ?? '';

    // Lỗ hổng High (A08:2021): Giải tuần tự hóa dữ liệu người dùng không tin cậy bằng unserialize()
    $prefs = unserialize($rawCookie);
    return $prefs;
}
