<?php
session_start();
if (!isset($_SESSION['user_id'])) { header("Location: login.php"); exit; }

require 'layout.php';
require_once 'db.php';

$typeFilter = strtoupper(trim((string)($_GET['type'] ?? 'ALL')));
if (!in_array($typeFilter, ['ALL', 'SAST', 'DAST', 'HEADERS_SSL'], true)) $typeFilter = 'ALL';
$search = trim((string)($_GET['q'] ?? ''));

$sql = "SELECT * FROM scan_history WHERE 1=1";
$params = [];
if ($typeFilter !== 'ALL') {
    $sql .= " AND scan_type = ?";
    $params[] = $typeFilter;
}
if ($search !== '') {
    $sql .= " AND target LIKE ?";
    $params[] = '%' . $search . '%';
}
$sql .= " ORDER BY scan_date DESC LIMIT 100";

$stmt = $pdo->prepare($sql);
$stmt->execute($params);
$scans = $stmt->fetchAll(PDO::FETCH_ASSOC);

$totalScans = (int)$pdo->query("SELECT COUNT(*) FROM scan_history")->fetchColumn();
$sastCount = (int)$pdo->query("SELECT COUNT(*) FROM scan_history WHERE scan_type = 'SAST'")->fetchColumn();
$dastCount = (int)$pdo->query("SELECT COUNT(*) FROM scan_history WHERE scan_type = 'DAST'")->fetchColumn();
$totalVulns = (int)$pdo->query("SELECT COALESCE(SUM(vuln_count), 0) FROM scan_history")->fetchColumn();
?>

<div class="d-flex flex-wrap justify-content-between align-items-end gap-3 mb-4">
    <div>
        <h2 class="fw-bold mb-1"><i class="bi bi-file-earmark-bar-graph text-primary me-2"></i>Trung tâm Báo cáo Bảo mật</h2>
        <p class="text-muted mb-0">Xuất báo cáo chi tiết từng phiên quét hoặc báo cáo tổng hợp toàn hệ thống ra file <strong>PDF</strong> và <strong>Word (.docx)</strong>.</p>
    </div>
    <div class="d-flex flex-wrap gap-2">
        <a href="export_report.php?scope=all&type=<?= urlencode($typeFilter) ?>&format=pdf" class="btn btn-danger fw-semibold">
            <i class="bi bi-file-earmark-pdf me-1"></i>Xuất Tổng hợp PDF
        </a>
        <a href="export_report.php?scope=all&type=<?= urlencode($typeFilter) ?>&format=docx" class="btn btn-primary fw-semibold">
            <i class="bi bi-file-earmark-word me-1"></i>Xuất Tổng hợp Word (.docx)
        </a>
        <a href="export_report.php?scope=all&type=<?= urlencode($typeFilter) ?>&format=html" target="_blank" class="btn btn-outline-dark">
            <i class="bi bi-printer me-1"></i>Xem trước Tổng hợp
        </a>
    </div>
</div>

<!-- KPI Summary -->
<div class="row g-3 mb-4">
    <div class="col-md-3">
        <div class="stat-card">
            <div class="icon-box bg-primary bg-opacity-10 text-primary"><i class="bi bi-clipboard-data"></i></div>
            <div class="stat-label mt-2">Tổng lượt quét</div>
            <div class="stat-value mb-0"><?= $totalScans ?></div>
        </div>
    </div>
    <div class="col-md-3">
        <div class="stat-card">
            <div class="icon-box bg-info bg-opacity-10 text-info"><i class="bi bi-folder-code"></i></div>
            <div class="stat-label mt-2">Báo cáo SAST (Mã nguồn)</div>
            <div class="stat-value mb-0"><?= $sastCount ?></div>
        </div>
    </div>
    <div class="col-md-3">
        <div class="stat-card">
            <div class="icon-box bg-warning bg-opacity-10 text-warning"><i class="bi bi-crosshair"></i></div>
            <div class="stat-label mt-2">Báo cáo DAST (URL)</div>
            <div class="stat-value mb-0"><?= $dastCount ?></div>
        </div>
    </div>
    <div class="col-md-3">
        <div class="stat-card">
            <div class="icon-box bg-danger bg-opacity-10 text-danger"><i class="bi bi-bug"></i></div>
            <div class="stat-label mt-2">Tổng lỗ hổng ghi nhận</div>
            <div class="stat-value mb-0 text-danger"><?= $totalVulns ?></div>
        </div>
    </div>
</div>

<!-- Bộ lọc & Thanh xuất nhiều mục -->
<div class="stat-card p-0 overflow-hidden">
    <div class="p-3 bg-light border-bottom d-flex flex-wrap justify-content-between align-items-center gap-2">
        <form method="GET" class="d-flex flex-wrap align-items-center gap-2 m-0">
            <div class="btn-group btn-group-sm">
                <a href="reports.php?type=ALL&q=<?= urlencode($search) ?>" class="btn <?= $typeFilter === 'ALL' ? 'btn-dark' : 'btn-outline-secondary' ?>">Tất cả</a>
                <a href="reports.php?type=SAST&q=<?= urlencode($search) ?>" class="btn <?= $typeFilter === 'SAST' ? 'btn-primary' : 'btn-outline-primary' ?>">SAST</a>
                <a href="reports.php?type=DAST&q=<?= urlencode($search) ?>" class="btn <?= $typeFilter === 'DAST' ? 'btn-danger' : 'btn-outline-danger' ?>">DAST</a>
                <a href="reports.php?type=HEADERS_SSL&q=<?= urlencode($search) ?>" class="btn <?= $typeFilter === 'HEADERS_SSL' ? 'btn-success' : 'btn-outline-success' ?>">Headers &amp; SSL</a>
            </div>
            <input type="hidden" name="type" value="<?= htmlspecialchars($typeFilter) ?>">
            <div class="input-group input-group-sm" style="width: 260px;">
                <input type="text" name="q" class="form-control" placeholder="Tìm theo tên thư mục / URL..." value="<?= htmlspecialchars($search) ?>">
                <button class="btn btn-outline-secondary" type="submit"><i class="bi bi-search"></i></button>
            </div>
        </form>

        <div id="multi-export-bar" class="d-none d-flex align-items-center gap-2">
            <span class="small fw-semibold text-primary" id="selected-count-label">Đã chọn 0 mục</span>
            <button type="button" class="btn btn-danger btn-sm" onclick="exportSelected('pdf')"><i class="bi bi-file-earmark-pdf me-1"></i>Xuất PDF mục chọn</button>
            <button type="button" class="btn btn-primary btn-sm" onclick="exportSelected('docx')"><i class="bi bi-file-earmark-word me-1"></i>Xuất Word mục chọn</button>
        </div>
    </div>

    <div class="table-responsive">
        <table class="table table-hover align-middle mb-0">
            <thead class="table-light">
                <tr>
                    <th class="ps-3" style="width:36px;"><input type="checkbox" class="form-check-input" id="check-all-scans" onclick="toggleAllScans(this)"></th>
                    <th>ID</th>
                    <th>Loại</th>
                    <th>Mục tiêu / Dự án</th>
                    <th>Phạm vi</th>
                    <th>Kết quả</th>
                    <th>Thời gian</th>
                    <th class="text-end pe-3">Xuất báo cáo</th>
                </tr>
            </thead>
            <tbody>
                <?php if (empty($scans)): ?>
                    <tr><td colspan="8" class="text-center py-5 text-muted">Chưa có dữ liệu báo cáo nào. Hãy vào <a href="scan.php">Quét bảo mật</a> để bắt đầu!</td></tr>
                <?php else: ?>
                    <?php foreach ($scans as $row):
                        $details = json_decode((string)$row['details'], true);
                        $scopeInfo = '';
                        if ($row['scan_type'] === 'SAST' && is_array($details)) {
                            $fc = (int)($details['files_scanned'] ?? 1);
                            $langs = is_array($details['languages'] ?? null) ? array_keys($details['languages']) : [];
                            $scopeInfo = $fc . ' file' . (!empty($langs) ? ' (' . implode(', ', array_slice($langs, 0, 3)) . (count($langs) > 3 ? '...' : '') . ')' : '');
                        } elseif ($row['scan_type'] === 'DAST' && is_array($details)) {
                            $scopeInfo = count($details) . ' payload kiểm thử';
                        } elseif ($row['scan_type'] === 'HEADERS_SSL' && is_array($details)) {
                            $scopeInfo = 'Điểm ' . (int)($details['score'] ?? 0) . '/100 (Hạng ' . (string)($details['grade'] ?? 'N/A') . ')';
                        }
                    ?>
                    <tr>
                        <td class="ps-3"><input type="checkbox" class="form-check-input scan-checkbox" value="<?= (int)$row['id'] ?>" onchange="updateSelectionBar()"></td>
                        <td class="fw-semibold">#<?= (int)$row['id'] ?></td>
                        <td>
                            <?php
                                $badgeCls = $row['scan_type'] === 'SAST' ? 'bg-primary' : ($row['scan_type'] === 'HEADERS_SSL' ? 'bg-success' : 'bg-danger');
                                $typeDisp = $row['scan_type'] === 'HEADERS_SSL' ? 'Headers & SSL' : $row['scan_type'];
                            ?>
                            <span class="badge <?= $badgeCls ?>">
                                <?= htmlspecialchars($typeDisp) ?>
                            </span>
                        </td>
                        <td class="text-truncate" style="max-width: 280px;" title="<?= htmlspecialchars($row['target']) ?>">
                            <strong><?= htmlspecialchars($row['target']) ?></strong>
                        </td>
                        <td class="small text-muted"><?= htmlspecialchars($scopeInfo ?: '—') ?></td>
                        <td>
                            <?php if ((int)$row['vuln_count'] > 0): ?>
                                <span class="badge bg-danger bg-opacity-10 text-danger border border-danger border-opacity-25 px-2 py-1"><?= (int)$row['vuln_count'] ?> lỗ hổng</span>
                            <?php else: ?>
                                <span class="badge bg-success bg-opacity-10 text-success border border-success border-opacity-25 px-2 py-1">An toàn</span>
                            <?php endif; ?>
                        </td>
                        <td class="small text-muted"><?= date('d/m/Y H:i', strtotime($row['scan_date'])) ?></td>
                        <td class="text-end pe-3 text-nowrap">
                            <a href="export_report.php?id=<?= (int)$row['id'] ?>&format=pdf" class="btn btn-sm btn-outline-danger" title="Tải file PDF">
                                <i class="bi bi-file-earmark-pdf"></i> PDF
                            </a>
                            <a href="export_report.php?id=<?= (int)$row['id'] ?>&format=docx" class="btn btn-sm btn-outline-primary ms-1" title="Tải file Word (.docx)">
                                <i class="bi bi-file-earmark-word"></i> Word
                            </a>
                            <a href="export_report.php?id=<?= (int)$row['id'] ?>&format=html" target="_blank" class="btn btn-sm btn-outline-secondary ms-1" title="Xem trước & In">
                                <i class="bi bi-eye"></i>
                            </a>
                        </td>
                    </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<script>
function getSelectedIds() {
    return Array.from(document.querySelectorAll('.scan-checkbox:checked')).map(cb => cb.value);
}
function updateSelectionBar() {
    const ids = getSelectedIds();
    const bar = document.getElementById('multi-export-bar');
    if (ids.length > 0) {
        bar.classList.remove('d-none');
        document.getElementById('selected-count-label').innerText = 'Đã chọn ' + ids.length + ' lượt quét';
    } else {
        bar.classList.add('d-none');
    }
}
function toggleAllScans(master) {
    document.querySelectorAll('.scan-checkbox').forEach(cb => { cb.checked = master.checked; });
    updateSelectionBar();
}
function exportSelected(fmt) {
    const ids = getSelectedIds();
    if (!ids.length) return;
    window.location.href = 'export_report.php?ids=' + encodeURIComponent(ids.join(',')) + '&format=' + encodeURIComponent(fmt);
}
</script>

</div> <!-- Đóng main-content -->
</body>
</html>
