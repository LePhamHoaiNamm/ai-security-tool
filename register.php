<?php
session_start();
require 'db.php'; // Kết nối Database

// Nếu đã đăng nhập thì vào thẳng dashboard
if (isset($_SESSION['user_id'])) {
    header("Location: dashboard.php");
    exit;
}

$error = '';
$success = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim($_POST['username']);
    $password = $_POST['password'];
    $confirm_password = $_POST['confirm_password'];

    // Kiểm tra dữ liệu
    if (empty($username) || empty($password) || empty($confirm_password)) {
        $error = "Vui lòng nhập đầy đủ thông tin!";
    } elseif ($password !== $confirm_password) {
        $error = "Mật khẩu xác nhận không khớp!";
    } elseif (strlen($password) < 6) {
        $error = "Mật khẩu phải có ít nhất 6 ký tự!";
    } else {
        // Kiểm tra user tồn tại
        $stmt = $pdo->prepare("SELECT id FROM users WHERE username = ?");
        $stmt->execute([$username]);
        if ($stmt->fetch()) {
            $error = "Tên đăng nhập này đã có người sử dụng!";
        } else {
            // Thêm user mới (Mặc định role là 'user')
            // Lưu ý: Trong đồ án dùng plain text cho dễ test, thực tế phải dùng password_hash()
            $stmt = $pdo->prepare("INSERT INTO users (username, password, role) VALUES (?, ?, 'user')");
            if ($stmt->execute([$username, $password])) {
                $success = "Đăng ký thành công! Bạn có thể đăng nhập ngay.";
            } else {
                $error = "Có lỗi xảy ra, vui lòng thử lại!";
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Đăng ký - AI Security</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.1/font/bootstrap-icons.css">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        body {
            font-family: 'Inter', sans-serif;
            background-color: #111827;
            height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            margin: 0;
        }
        .register-card {
            background-color: #1f2937;
            border-radius: 15px;
            padding: 40px;
            width: 100%;
            max-width: 450px;
            box-shadow: 0 10px 25px rgba(0,0,0,0.5);
            border: 1px solid #374151;
        }
        .logo-icon {
            font-size: 3rem;
            color: #3b82f6;
            text-align: center;
            margin-bottom: 10px;
        }
        .form-control {
            background-color: #374151;
            border: 1px solid #4b5563;
            color: #fff;
            padding: 12px;
        }
        .form-control:focus {
            background-color: #374151;
            color: #fff;
            border-color: #3b82f6;
            box-shadow: 0 0 0 0.25rem rgba(59, 130, 246, 0.25);
        }
        .btn-register {
            background-color: #3b82f6;
            border: none;
            padding: 12px;
            font-weight: 600;
            border-radius: 8px;
            transition: 0.3s;
        }
        .btn-register:hover {
            background-color: #2563eb;
            box-shadow: 0 0 15px rgba(59, 130, 246, 0.5);
        }
    </style>
</head>
<body>

    <div class="register-card">
        <div class="logo-icon">
            <i class="bi bi-person-plus-fill"></i>
        </div>
        <h3 class="text-center text-white fw-bold mb-1">Tạo tài khoản mới</h3>
        <p class="text-center text-muted mb-4" style="font-size: 0.9rem;">Tham gia cùng AI Security ngay hôm nay</p>

        <?php if ($error): ?>
            <div class="alert alert-danger border-0 bg-danger bg-opacity-25 text-danger text-center py-2">
                <i class="bi bi-exclamation-triangle me-2"></i> <?= $error ?>
            </div>
        <?php endif; ?>

        <?php if ($success): ?>
            <div class="alert alert-success border-0 bg-success bg-opacity-25 text-success text-center py-2">
                <i class="bi bi-check-circle me-2"></i> <?= $success ?><br>
                <a href="login.php" class="fw-bold text-success text-decoration-underline mt-2 d-inline-block">Đăng nhập ngay</a>
            </div>
        <?php endif; ?>

        <form method="POST" action="">
            <div class="mb-3">
                <label class="form-label text-light">Tên đăng nhập</label>
                <input type="text" name="username" class="form-control" placeholder="Nhập tên đăng nhập" required>
            </div>
            <div class="mb-3">
                <label class="form-label text-light">Mật khẩu</label>
                <input type="password" name="password" class="form-control" placeholder="Tối thiểu 6 ký tự" required>
            </div>
            <div class="mb-4">
                <label class="form-label text-light">Xác nhận mật khẩu</label>
                <input type="password" name="confirm_password" class="form-control" placeholder="Nhập lại mật khẩu" required>
            </div>
            <button type="submit" class="btn btn-primary btn-register w-100 text-white mb-3">
                Đăng ký <i class="bi bi-person-check ms-1"></i>
            </button>
            
            <div class="text-center mt-3">
                <a href="login.php" class="text-primary text-decoration-none fw-bold" style="font-size: 0.9rem;">Đã có tài khoản?</a>
                <a href="login.php" class="text-primary text-decoration-none fw-bold" style="font-size: 0.9rem;">Đăng nhập</a>
            </div>
        </form>
    </div>

</body>
</html>