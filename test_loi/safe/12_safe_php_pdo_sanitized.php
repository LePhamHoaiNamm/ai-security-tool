<?php
/**
 * Kịch bản 12 (PHP - Safe / False-Positive Trap):
 * Kiểm chứng năng lực Taint Tracking + loại bỏ comment + xác thực đầu vào an toàn.
 * Kỳ vọng: 0 lỗ hổng (An toàn tuyệt đối).
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('Test fixture only');
}

// Bẫy comment (KHÔNG được cảnh báo):
// $sql = "SELECT * FROM users WHERE id = " . $_GET['id'];
// mysqli_query($conn, $sql);
/* shell_exec("ping -c 1 " . $_POST['host']); */

function demo_safe_profile(PDO $pdo): array {
    // 1. Ép kiểu nguyên (xóa taint) + Prepared Statement
    $userId = (int)($_GET['id'] ?? 0);
    $stmt = $pdo->prepare('SELECT id, username, email FROM users WHERE id = ?');
    $stmt->execute([$userId]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC) ?: [];

    // 2. Escape HTML trước khi xuất ra trình duyệt
    $displayName = (string)($user['username'] ?? 'Khách');
    echo '<p>' . htmlspecialchars($displayName, ENT_QUOTES, 'UTF-8') . '</p>';

    // 3. Băm mật khẩu chuẩn bằng password_hash (bcrypt/argon2)
    $newPwd = getenv('APP_INIT_PASS') ?: '';
    if ($newPwd !== '') {
        $user['hash_ready'] = password_hash($newPwd, PASSWORD_DEFAULT);
    }

    return $user;
}
