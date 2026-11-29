<?php
session_start();
// Kiểm tra đăng nhập
if (!isset($_SESSION['user_id'])) { header("Location: login.php"); exit; }

require 'layout.php'; // Gọi thanh menu
require 'db.php';     // Kết nối DB

// Lấy thông tin user từ DB
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
$stmt->execute([$_SESSION['user_id']]);
$user = $stmt->fetch();

// Nếu không tìm thấy user (trường hợp user bị xóa khỏi DB)
if (!$user) {
    echo "<div class='alert alert-danger'>Không tìm thấy thông tin người dùng!</div>";
    echo "</div></body></html>";
    exit;
}
?>

<!-- NỘI DUNG CHÍNH -->
<div class="mb-4">
    <h2 class="fw-bold">Hồ sơ cá nhân</h2>
    <p class="text-muted">Quản lý thông tin tài khoản của bạn.</p>
</div>

<div class="row">
    <div class="col-md-6">
        <div class="stat-card">
            <div class="text-center mb-4">
                <!-- Avatar Gradient -->
                <div class="text-white rounded-circle d-inline-flex align-items-center justify-content-center mb-3" style="width:80px; height:80px; font-size:2rem; font-weight:bold; background: linear-gradient(135deg, #3b82f6, #8b5cf6);">
                    <?= strtoupper(substr($user['username'], 0, 1)) ?>
                </div>
                <h4 class="fw-bold"><?= ucfirst(htmlspecialchars($user['username'])) ?></h4>
                <span class="badge bg-primary px-3 py-2 mt-1">
                    <?= (($user['role'] ?? '') === 'admin') ? 'Quản trị viên' : 'Thành viên' ?>
                </span>
            </div>
            <ul class="list-group list-group-flush">
                <li class="list-group-item d-flex justify-content-between align-items-center bg-transparent">
                    <span class="text-muted">ID tài khoản</span>
                    <strong>#<?= $user['id'] ?></strong>
                </li>
                <li class="list-group-item d-flex justify-content-between align-items-center bg-transparent">
                    <span class="text-muted">Tên đăng nhập</span>
                    <strong><?= htmlspecialchars($user['username']) ?></strong>
                </li>
                <li class="list-group-item d-flex justify-content-between align-items-center bg-transparent">
                    <span class="text-muted">Ngày tham gia</span>
                    <strong><?= isset($user['created_at']) ? date('d/m/Y', strtotime($user['created_at'])) : 'N/A' ?></strong>
                </li>
            </ul>
        </div>
    </div>
</div>

</div> <!-- Đóng thẻ main-content từ layout.php -->
</body>
</html>