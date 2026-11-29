<?php
session_start();
require 'db.php'; // Gọi file kết nối Database

// Nếu đã đăng nhập thì chuyển thẳng vào Dashboard
if (isset($_SESSION['user_id'])) {
    header("Location: dashboard.php");
    exit;
}

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim($_POST['username']);
    $password = $_POST['password'];

    if (empty($username) || empty($password)) {
        $error = "Vui lòng nhập đầy đủ tên đăng nhập và mật khẩu!";
    } else {
        // Truy vấn kiểm tra user (Dùng Prepared Statement để chống SQLi)
        $stmt = $pdo->prepare("SELECT * FROM users WHERE username = ?");
        $stmt->execute([$username]);
        $user = $stmt->fetch();

        // Kiểm tra mật khẩu
        if ($user && $password === $user['password']) {
            // Đăng nhập thành công -> Lưu Session
            $_SESSION['user_id'] = $user['id'];
            $_SESSION['username'] = $user['username'];
            $_SESSION['role'] = $user['role'];
            
            header("Location: dashboard.php"); // SỬA: Chuyển thẳng vào Dashboard
            exit;
        } else {
            $error = "Tên đăng nhập hoặc mật khẩu không chính xác!";
        }
    }
}
?>
<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Đăng nhập - AI Security</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.1/font/bootstrap-icons.css">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        body {
            font-family: 'Inter', sans-serif;
            background-color: #111827; /* Nền tối giống Sidebar */
            height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            margin: 0;
        }
        .login-card {
            background-color: #1f2937;
            border-radius: 15px;
            padding: 40px;
            width: 100%;
            max-width: 400px;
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
        .btn-login {
            background-color: #3b82f6;
            border: none;
            padding: 12px;
            font-weight: 600;
            border-radius: 8px;
            transition: 0.3s;
        }
        .btn-login:hover {
            background-color: #2563eb;
            box-shadow: 0 0 15px rgba(59, 130, 246, 0.5);
        }
    </style>
</head>
<body>

    <div class="login-card">
        <div class="logo-icon">
            <i class="bi bi-shield-lock-fill"></i>
        </div>
        <h3 class="text-center text-white fw-bold mb-1">AI Security</h3>
        <p class="text-center text-muted mb-4" style="font-size: 0.9rem;">Giải pháp bảo mật cho Vibecoder</p>

        <?php if ($error): ?>
            <div class="alert alert-danger border-0 bg-danger bg-opacity-25 text-danger text-center py-2">
                <i class="bi bi-exclamation-triangle me-2"></i> <?= $error ?>
            </div>
        <?php endif; ?>

        <form method="POST" action="">
            <div class="mb-3">
                <label class="form-label text-light">Tên đăng nhập</label>
                <input type="text" name="username" class="form-control" placeholder="Nhập tên đăng nhập" required>
            </div>
            <div class="mb-4">
                <label class="form-label text-light">Mật khẩu</label>
                <input type="password" name="password" class="form-control" placeholder="Nhập mật khẩu" required>
            </div>
            <button type="submit" class="btn btn-primary btn-login w-100 text-white">
                Đăng nhập <i class="bi bi-box-arrow-in-right ms-1"></i>
            </button>
        </form>

        <!-- ĐÃ THÊM PHẦN CHUYỂN HƯỚNG SANG TRANG ĐĂNG KÝ -->
        <div class="text-center mt-4">
            <a href="register.php" class="text-primary text-decoration-none fw-bold" style="font-size: 0.9rem;">Quên mật khẩu?</a>
            <a href="register.php" class="text-primary text-decoration-none fw-bold" style="font-size: 0.9rem;">Đăng ký ngay</a>
        </div>
    </div>

</body>
</html>