<?php
/**
 * Kịch bản 01 (PHP - Vulnerable): SQL Injection + Weak Hashing (MD5) + Hardcoded Credentials
 * Mức độ dự kiến: Critical (SQLi), High (Hardcoded Credentials), Medium (Weak Password Hashing)
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('Test fixture only');
}

function demo_login_vulnerable(mysqli $conn): ?array {
    $db_password = "ProdDbSecretPassword2026!";
    $username = $_POST['username'] ?? '';
    $password = $_POST['password'] ?? '';

    // Lỗ hổng Medium (A02:2021): Dùng MD5 băm mật khẩu không có salt
    $hashed = md5($password);

    // Lỗ hổng Critical (A03:2021): Nối trực tiếp biến đầu vào người dùng vào câu lệnh SQL
    $sql = "SELECT id, username, role FROM users WHERE username = '" . $username . "' AND password = '" . $hashed . "'";
    $result = mysqli_query($conn, $sql);

    if ($result && $row = mysqli_fetch_assoc($result)) {
        return $row;
    }
    return null;
}
