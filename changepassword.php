<?php
session_start();
if (!isset($_SESSION['user_id'])) { header("Location: login.php"); exit; }
require 'layout.php';

$msg = '';
$msgType = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $old_pass = $_POST['old_password'];
    $new_pass = $_POST['new_password'];
    $confirm_pass = $_POST['confirm_password'];

    $stmt = $pdo->prepare("SELECT password FROM users WHERE id = ?");
    $stmt->execute([$_SESSION['user_id']]);
    $user = $stmt->fetch();

    if ($user && $old_pass === $user['password']) {
        if ($new_pass === $confirm_pass) {
            if (strlen($new_pass) >= 6) {
                $update = $pdo->prepare("UPDATE users SET password = ? WHERE id = ?");
                $update->execute([$new_pass, $_SESSION['user_id']]);
                $msg = "Đổi mật khẩu thành công!";
                $msgType = "success";
            } else {
                $msg = "Mật khẩu mới phải có ít nhất 6 ký tự.";
                $msgType = "warning";
            }
        } else {
            $msg = "Mật khẩu xác nhận không khớp.";
            $msgType = "danger";
        }
    } else {
        $msg = "Mật khẩu hiện tại không đúng.";
        $msgType = "danger";
    }
}
?>

<div class="mb-4">
    <h2 class="fw-bold">Đổi mật khẩu</h2>
    <p class="text-muted">Cập nhật mật khẩu để bảo vệ tài khoản của bạn.</p>
</div>

<div class="row">
    <div class="col-md-6">
        <div class="stat-card">
            <?php if ($msg): ?>
                <div class="alert alert-<?= $msgType ?>"><?= $msg ?></div>
            <?php endif; ?>

            <form method="POST">
                <div class="mb-3">
                    <label class="form-label fw-bold">Mật khẩu hiện tại</label>
                    <input type="password" name="old_password" class="form-control" required>
                </div>
                <div class="mb-3">
                    <label class="form-label fw-bold">Mật khẩu mới</label>
                    <input type="password" name="new_password" class="form-control" required>
                </div>
                <div class="mb-4">
                    <label class="form-label fw-bold">Xác nhận mật khẩu mới</label>
                    <input type="password" name="confirm_password" class="form-control" required>
                </div>
                <button type="submit" class="btn btn-primary w-100 fw-bold">Cập nhật mật khẩu</button>
            </form>
        </div>
    </div>
</div>

</div> <!-- Đóng thẻ main-content từ layout.php (BẮT BUỘC PHẢI CÓ) -->
</body>
</html>