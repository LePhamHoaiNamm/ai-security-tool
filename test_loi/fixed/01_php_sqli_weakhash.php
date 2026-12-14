<?php
/**
 * Kịch bản 01 (PHP - Fixed): Đã khắc phục SQL Injection, Weak Hashing (MD5) và Hardcoded Credentials.
 * Biện pháp áp dụng:
 *   1. Đọc mật khẩu DB từ biến môi trường getenv('DB_PASSWORD') thay vì gán cứng.
 *   2. Dùng PDO Prepared Statement với tham số ràng buộc (?) thay cho nối chuỗi SQL.
 *   3. Dùng password_verify() kết hợp hash tạo bởi password_hash() thay cho md5().
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('Test fixture only');
}

function demo_login_fixed(PDO $pdo): ?array {
    $dbPass = getenv('DB_PASSWORD') ?: '';
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if ($username === '' || $password === '' || $dbPass === '') {
        return null;
    }

    // Đã vá Critical (SQLi): Truy vấn tham số hóa hoàn toàn
    $stmt = $pdo->prepare('SELECT id, username, role, password_hash FROM users WHERE username = ? LIMIT 1');
    $stmt->execute([$username]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);

    // Đã vá Medium (Weak Hash): Kiểm tra mật khẩu an toàn bằng password_verify()
    if ($row && password_verify($password, (string)$row['password_hash'])) {
        unset($row['password_hash']);
        return $row;
    }
    return null;
}
