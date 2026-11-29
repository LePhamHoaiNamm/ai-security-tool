<?php
// layout.php - Phần khung giao diện chung
if (session_status() === PHP_SESSION_NONE) {
    session_start();
}
// Đảm bảo kết nối DB
require_once 'db.php'; 

// ==========================================
// XỬ LÝ THÔNG BÁO (SỬ DỤNG UNIX TIMESTAMP)
// ==========================================
$current_time = time(); // Lấy thời gian hiện tại (dạng số giây)

// Nếu đang ở trang Lỗ hổng (vulnerabilities.php), đánh dấu là đã đọc
if (basename($_SERVER['PHP_SELF']) == 'vulnerabilities.php') {
    $_SESSION['last_notif_view'] = $current_time;
}

// Nếu chưa từng xem, mặc định lấy thời gian hiện tại (để không hiện số cũ)
if (!isset($_SESSION['last_notif_view'])) {
    $_SESSION['last_notif_view'] = $current_time; 
}

$last_view_time = $_SESSION['last_notif_view'];

// Lấy danh sách các lỗi để đếm và hiển thị
$stmt_notif = $pdo->query("SELECT id, target, vuln_count, scan_date FROM scan_history WHERE vuln_count > 0 ORDER BY scan_date DESC LIMIT 10");
$recent_scans = $stmt_notif->fetchAll();

$unread_count = 0;
$display_notifs = [];

foreach ($recent_scans as $scan) {
    // Chuyển thời gian từ Database (DATETIME) sang Timestamp để so sánh
    $scan_time = strtotime($scan['scan_date']); 
    
    // Nếu thời gian quét LỚN HƠN thời gian xem lần cuối -> Là thông báo chưa đọc
    if ($scan_time > $last_view_time) {
        $unread_count++;
    }

    // Chỉ lấy 3 thông báo mới nhất để hiển thị trong menu sổ xuống
    if (count($display_notifs) < 3) {
        $scan['is_unread'] = ($scan_time > $last_view_time);
        $display_notifs[] = $scan;
    }
}
?>
<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AI Security Dashboard</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.1/font/bootstrap-icons.css">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>

    <style>
        body { font-family: 'Inter', sans-serif; background-color: #f4f6f9; }
        
        /* Sidebar CSS */
        .sidebar { width: 260px; height: 100vh; position: fixed; top: 0; left: 0; background-color: #111827; color: #9ca3af; padding-top: 20px; z-index: 1050; }
        .sidebar .logo { color: #fff; font-weight: 700; font-size: 1.2rem; padding: 0 20px; margin-bottom: 30px; display: flex; align-items: center;}
        .sidebar .logo i { color: #3b82f6; font-size: 1.5rem; margin-right: 10px; }
        .sidebar .menu-title { font-size: 0.75rem; font-weight: 600; text-transform: uppercase; margin: 20px 20px 10px; color: #6b7280;}
        .sidebar a { display: flex; align-items: center; padding: 12px 20px; color: #9ca3af; text-decoration: none; font-weight: 500; transition: 0.3s;}
        .sidebar a:hover, .sidebar a.active { background-color: #1f2937; color: #fff; border-left: 4px solid #3b82f6; }
        .sidebar a i { margin-right: 15px; font-size: 1.2rem; }
        
        /* Main Content CSS */
        .main-content { margin-left: 260px; padding: 20px 40px; }
        .topbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 30px; }
        .search-box { background: #fff; border-radius: 8px; padding: 8px 15px; width: 400px; border: 1px solid #e5e7eb; display: flex; align-items: center;}
        .search-box input { border: none; outline: none; width: 100%; margin-left: 10px; }
        
        /* Card & UI CSS */
        .stat-card { background: #fff; border-radius: 12px; padding: 20px; border: 1px solid #e5e7eb; height: 100%; }
        .stat-value { font-size: 2rem; font-weight: 700; margin: 10px 0; }
        .stat-label { color: #6b7280; font-size: 0.9rem; font-weight: 500;}
        .icon-box { width: 40px; height: 40px; border-radius: 8px; display: flex; align-items: center; justify-content: center; font-size: 1.2rem;}
        .btn-primary-custom { background-color: #3b82f6; border: none; border-radius: 8px; padding: 10px 20px; font-weight: 600;}
        .btn-primary-custom:hover { background-color: #2563eb; }
        
        /* Admin Dropdown CSS */
        .admin-btn { transition: all 0.3s ease; }
        .admin-btn:hover { box-shadow: 0 4px 12px rgba(0,0,0,0.1) !important; background-color: #f8fafc !important; }
        
        /* Notification Dropdown CSS */
        .notif-dropdown { width: 320px; border-radius: 12px; padding: 0; overflow: hidden; }
        .notif-header { background: #f8fafc; padding: 12px 15px; font-weight: 700; border-bottom: 1px solid #e5e7eb; }
        .notif-item { padding: 12px 15px; border-bottom: 1px solid #f1f5f9; transition: background 0.2s; }
        .notif-item:hover { background: #f8fafc; }
        .notif-unread { background-color: #eff6ff; } /* Màu xanh nhạt cho thông báo chưa đọc */
    </style>
</head>
<body>

    <!-- SIDEBAR -->
    <div class="sidebar">
        <div class="logo">
            <i class="bi bi-shield-check"></i> AI Security
        </div>
        
        <div class="menu-title">Không gian làm việc</div>
        <a href="dashboard.php" class="<?= basename($_SERVER['PHP_SELF']) == 'dashboard.php' ? 'active' : '' ?>"><i class="bi bi-grid"></i> Tổng quan</a>
        <a href="scan.php" class="<?= (basename($_SERVER['PHP_SELF']) == 'scan.php' && ($_GET['tab'] ?? '') !== 'headers') ? 'active' : '' ?>"><i class="bi bi-search"></i> Quét bảo mật</a>
        <a href="vulnerabilities.php" class="<?= basename($_SERVER['PHP_SELF']) == 'vulnerabilities.php' ? 'active' : '' ?>"><i class="bi bi-shield-exclamation"></i> Lỗ hổng</a>
        <a href="reports.php" class="<?= basename($_SERVER['PHP_SELF']) == 'reports.php' ? 'active' : '' ?>"><i class="bi bi-file-earmark-text"></i> Báo cáo</a>
        <a href="history.php" class="<?= basename($_SERVER['PHP_SELF']) == 'history.php' ? 'active' : '' ?>"><i class="bi bi-clock-history"></i> Lịch sử quét</a>
        <a href="benchmark.php" class="<?= basename($_SERVER['PHP_SELF']) == 'benchmark.php' ? 'active' : '' ?>"><i class="bi bi-bar-chart-line"></i> Benchmark</a>
    </div>

    <!-- MAIN CONTENT WRAPPER -->
    <div class="main-content">
        <!-- TOPBAR -->
        <div class="topbar">
            <div class="search-box">
                <i class="bi bi-search text-muted"></i>
                <input type="text" placeholder="Tìm báo cáo, dự án...">
            </div>
            <div class="d-flex align-items-center">
                
                <!-- CHUÔNG THÔNG BÁO -->
                <div class="dropdown me-4">
                    <a href="#" class="text-muted text-decoration-none position-relative" role="button" id="notifDropdown" data-bs-toggle="dropdown" aria-expanded="false">
                        <i class="bi bi-bell fs-5"></i>
                        <?php if($unread_count > 0): ?>
                            <span class="position-absolute top-0 start-100 translate-middle badge rounded-pill bg-danger" style="font-size:0.6rem;">
                                <?= $unread_count ?>
                            </span>
                        <?php endif; ?>
                    </a>
                    
                    <!-- Menu sổ xuống của chuông -->
                    <ul class="dropdown-menu dropdown-menu-end shadow-lg border-0 mt-3 notif-dropdown" aria-labelledby="notifDropdown">
                        <li class="notif-header d-flex justify-content-between align-items-center">
                            <span>Thông báo mới</span>
                            <span class="badge bg-danger rounded-pill"><?= $unread_count ?></span>
                        </li>
                        
                        <?php if(empty($display_notifs)): ?>
                            <li><a class="dropdown-item text-muted py-4 text-center" href="#">Không có thông báo mới</a></li>
                        <?php else: 
                            foreach($display_notifs as $rv): ?>
                                <li>
                                    <!-- Link này dẫn đến trang chi tiết và kích hoạt reset số thông báo -->
                                    <a class="dropdown-item notif-item <?= $rv['is_unread'] ? 'notif-unread' : '' ?>" href="vulnerabilities.php?id=<?= $rv['id'] ?>">
                                        <div class="d-flex align-items-start">
                                            <div class="<?= $rv['is_unread'] ? 'bg-danger text-white' : 'bg-secondary text-white' ?> bg-opacity-75 rounded-circle p-2 me-3">
                                                <i class="bi bi-exclamation-triangle"></i>
                                            </div>
                                            <div>
                                                <div class="fw-bold text-dark" style="font-size:0.85rem;">Phát hiện <?= $rv['vuln_count'] ?> lỗ hổng</div>
                                                <div class="text-muted text-truncate" style="font-size:0.75rem; max-width:200px;">Tại: <?= htmlspecialchars($rv['target']) ?></div>
                                                <div class="text-muted" style="font-size:0.65rem; margin-top:2px;"><?= date('H:i d/m', strtotime($rv['scan_date'])) ?></div>
                                            </div>
                                        </div>
                                    </a>
                                </li>
                            <?php endforeach; 
                        endif; ?>
                        <li><a class="dropdown-item text-center fw-bold text-primary py-2" href="vulnerabilities.php">Xem tất cả lỗ hổng</a></li>
                    </ul>
                </div>
                
                <!-- KHUNG ADMIN -->
                <div class="dropdown">
                    <a href="#" class="admin-btn d-flex align-items-center bg-white px-2 py-1 rounded-pill shadow-sm border text-decoration-none" role="button" id="adminDropdown" data-bs-toggle="dropdown" aria-expanded="false">
                        <div class="text-white rounded-circle d-flex align-items-center justify-content-center me-2" style="width:38px; height:38px; font-weight:600; background: linear-gradient(135deg, #3b82f6, #8b5cf6); box-shadow: 0 2px 5px rgba(59, 130, 246, 0.4);">
                            <?= strtoupper(substr($_SESSION['username'] ?? 'A', 0, 1)) ?>
                        </div>
                        <div class="d-flex flex-column text-start me-3">
                            <span class="text-dark fw-bold" style="font-size:0.85rem; line-height:1.2;">
                                <?= ucfirst(htmlspecialchars($_SESSION['username'] ?? 'Admin')) ?>
                            </span>
                            <span class="text-muted" style="font-size:0.7rem;">
                                <?= (($_SESSION['role'] ?? '') === 'admin') ? 'Quản trị viên' : 'Thành viên' ?>
                            </span>
                        </div>
                        <i class="bi bi-chevron-down text-muted me-1" style="font-size: 0.7rem;"></i>
                    </a>
                    
                    <ul class="dropdown-menu dropdown-menu-end shadow-lg border-0 mt-2" aria-labelledby="adminDropdown" style="border-radius: 12px; padding: 10px;">
                        <li><a class="dropdown-item rounded-2 py-2 fw-medium" href="profile.php"><i class="bi bi-person me-2 text-primary"></i> Xem Profile</a></li>
                        <li><a class="dropdown-item rounded-2 py-2 fw-medium" href="changepassword.php"><i class="bi bi-key me-2 text-warning"></i> Đổi mật khẩu</a></li>
                        <li><hr class="dropdown-divider my-2"></li>
                        <li><a class="dropdown-item rounded-2 py-2 fw-medium text-danger" href="logout.php"><i class="bi bi-box-arrow-right me-2"></i> Đăng xuất</a></li>
                    </ul>
                </div>

            </div>
        </div>