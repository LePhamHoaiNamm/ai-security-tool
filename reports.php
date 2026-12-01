<?php
// report.php - Trang Bao cao (Sprint 7): liet ke cac lan quet + nut xuat Word/PDF
// Nhan "Bao cao" o sidebar se tro toi trang nay (sua href="#" thanh href="report.php" trong layout.php).
session_start();
if (!isset($_SESSION['user_id'])) { header("Location: login.php"); exit; }
require 'layout.php';
require 'db.php';

// Thong ke tong quan
$total_scans = (int)$pdo->query("SELECT COUNT(*) FROM scan_history")->fetchColumn();
$total_vulns = (int)$pdo->query("SELECT COALESCE(SUM(vuln_count), 0) FROM scan_history")->fetchColumn();
$by_type = $pdo->query("SELECT scan_type, COUNT(*) AS c FROM scan_history GROUP BY scan_type")->fetchAll(PDO::FETCH_KEY_PAIR);
$count_sast = (int)($by_type['SAST'] ?? 0);
$count_dast = (int)($by_type['DAST'] ?? 0);
$count_ssl  = (int)($by_type['SSL'] ?? 0);

// 50 lan quet gan nhat
$stmt = $pdo->query("SELECT id, scan_type, target, vuln_count, scan_date FROM scan_history ORDER BY scan_date DESC LIMIT 50");
$rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

function type_badge($t) {
    if ($t === 'SAST') return 'bg-primary';
    if ($t === 'DAST') return 'bg-danger';
    if ($t === 'SSL') return 'bg-warning text-dark';
    return 'bg-secondary';
}
?>

<div class="d-flex justify-content-between align-items-end mb-4">
    <div>
        <h2 class="fw-bold mb-0">Báo cáo</h2>
        <p class="text-muted">Tổng hợp các lần quét và xuất báo cáo ra file Word / PDF.</p>
    </div>
</div>

<div class="row g-4 mb-4">
    <div class="col-md-3">
        <div class="stat-card">
            <div class="stat-label">Tổng số lần quét</div>
            <div class="stat-value"><?= $total_scans ?></div>
            <div class="text-muted small">SAST <?= $count_sast ?> &middot; DAST <?= $count_dast ?> &middot; SSL <?= $count_ssl ?></div>
        </div>
    </div>
    <div class="col-md-3">
        <div class="stat-card">
            <div class="stat-label">Tổng lỗ hổng phát hiện</div>
            <div class="stat-value text-danger"><?= $total_vulns ?></div>
            <div class="text-muted small">Cộng dồn mọi lần quét</div>
        </div>
    </div>
    <div class="col-md-3">
        <div class="stat-card">
            <div class="stat-label">Quét SAST</div>
            <div class="stat-value text-primary"><?= $count_sast ?></div>
            <div class="text-muted small">Phân tích tĩnh mã nguồn</div>
        </div>
    </div>
    <div class="col-md-3">
        <div class="stat-card">
            <div class="stat-label">Quét DAST / SSL</div>
            <div class="stat-value"><?= $count_dast + $count_ssl ?></div>
            <div class="text-muted small">DAST <?= $count_dast ?> &middot; SSL <?= $count_ssl ?></div>
        </div>
    </div>
</div>

<div class="stat-card">
    <h5 class="fw-bold mb-3"><i class="bi bi-file-earmark-text text-primary me-2"></i> Danh sách báo cáo</h5>
    <?php if (empty($rows)): ?>
        <p class="text-muted mb-0">Chưa có lần quét nào. Quét thử một file hoặc một URL ở mục "Quét bảo mật" rồi quay lại đây.</p>
    <?php else: ?>
    <div class="table-responsive">
        <table class="table table-hover align-middle mb-0">
            <thead class="table-dark">
                <tr>
                    <th>ID</th>
                    <th>Loại</th>
                    <th>Mục tiêu</th>
                    <th>Lỗ hổng</th>
                    <th>Thời gian</th>
                    <th>Xuất báo cáo</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($rows as $row): ?>
                <tr>
                    <td>#<?= (int)$row['id'] ?></td>
                    <td><span class="badge <?= type_badge($row['scan_type']) ?>"><?= htmlspecialchars($row['scan_type']) ?></span></td>
                    <td class="text-truncate" style="max-width: 300px;"><?= htmlspecialchars($row['target']) ?></td>
                    <td>
                        <?php if ((int)$row['vuln_count'] > 0): ?>
                            <span class="text-danger fw-bold"><?= (int)$row['vuln_count'] ?> lỗi</span>
                        <?php else: ?>
                            <span class="text-success">An toàn</span>
                        <?php endif; ?>
                    </td>
                    <td><?= date('d/m/Y H:i', strtotime($row['scan_date'])) ?></td>
                    <td>
                        <a class="btn btn-sm btn-outline-primary me-1" href="export_scan.php?scan_id=<?= (int)$row['id'] ?>&amp;format=word">
                            <i class="bi bi-file-earmark-word"></i> Word
                        </a>
                        <a class="btn btn-sm btn-outline-danger" href="export_scan.php?scan_id=<?= (int)$row['id'] ?>&amp;format=print">
                            <i class="bi bi-file-earmark-pdf"></i> PDF
                        </a>
                    </td>
                </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <p class="text-muted small mt-3 mb-0">Nút Word tải file .doc mở được trong Word. Nút PDF mở trang in, bấm In rồi chọn Save as PDF.</p>
    <?php endif; ?>
</div>

</div> <!-- Đóng main-content -->
</body>
</html>
