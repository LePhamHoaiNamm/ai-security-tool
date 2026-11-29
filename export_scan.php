<?php
// Sprint 7 — Xuat bao cao ket qua quet (SAST la chinh, DAST doc duoc neu co).
// File duy nhat, khong can thu vien ngoai, dung chung db.php + bang scan_history
// ma Sprint 3/5/6 da ghi (details = JSON {has_vulnerability, vulnerabilities:[...]}).
//
// Cach dung (sau khi copy vao C:\xampp\htdocs\Test\):
//   Word:  export_scan.php?scan_id=12&format=word   -> tai file .doc mo duoc bang Word
//   In/PDF: export_scan.php?scan_id=12&format=print -> trang in, bam In roi chon "Save as PDF"
//   Mac dinh (khong truyen format): format=word.
// Neu chua dang nhap se chuyen ve login.php (giong dashboard.php).
session_start();
if (!isset($_SESSION['user_id'])) { header("Location: login.php"); exit; }
require 'db.php';

$scan_id = isset($_GET['scan_id']) ? (int)$_GET['scan_id'] : 0;
$format  = isset($_GET['format']) && $_GET['format'] === 'print' ? 'print' : 'word';

if ($scan_id <= 0) {
    http_response_code(400);
    die("Thieu scan_id. Vi du: export_scan.php?scan_id=12&format=word");
}

$stmt = $pdo->prepare("SELECT * FROM scan_history WHERE id = ?");
$stmt->execute([$scan_id]);
$scan = $stmt->fetch();
if (!$scan) {
    http_response_code(404);
    die("Khong tim thay lan quet #" . $scan_id . " trong scan_history.");
}

// --- Tach danh sach lo hong tu details (chiu duoc nhieu dang luu tru) ---
$vulns = [];   // moi phan tu: type, owasp, cwe, severity, line, explain, recommendation, fixed_code
$details = json_decode($scan['details'] ?? '', true);
if (is_array($details)) {
    // Dang SAST Sprint 5/6: {has_vulnerability, vulnerabilities:[...]}
    if (!empty($details['vulnerabilities']) && is_array($details['vulnerabilities'])) {
        foreach ($details['vulnerabilities'] as $v) {
            $vulns[] = [
                'type' => $v['type'] ?? 'Unknown',
                'owasp' => $v['owasp'] ?? 'N/A',
                'cwe' => $v['cwe'] ?? 'N/A',
                'severity' => $v['severity'] ?? 'High',
                'line' => $v['line'] ?? 'N/A',
                'explain' => $v['explain'] ?? ($v['explanation'] ?? ''),
                'recommendation' => $v['recommendation'] ?? '',
                'fixed_code' => $v['fixed_code'] ?? '',
            ];
        }
    }
    // Dang DAST (giong dashboard.php): mang cac item {type, result:{is_vulnerable, severity}}
    elseif (isset($details[0]) && is_array($details[0])) {
        foreach ($details as $item) {
            if (!empty($item['result']['is_vulnerable'])) {
                $vulns[] = [
                    'type' => $item['type'] ?? 'Unknown',
                    'owasp' => 'N/A',
                    'cwe' => 'N/A',
                    'severity' => $item['result']['severity'] ?? 'High',
                    'line' => 'URL',
                    'explain' => $item['result']['explanation'] ?? '',
                    'recommendation' => '',
                    'fixed_code' => '',
                ];
            }
        }
    }
}
// So luong that trong details thang the vuln_count neu JSON lech (truong hop Sprint 5 double-wrap cu)
$vuln_count = count($vulns) > 0 ? count($vulns) : (int)($scan['vuln_count'] ?? 0);

$h = function ($s) { return htmlspecialchars((string)($s ?? ''), ENT_QUOTES, 'UTF-8'); };
$sev_label = function ($s) {
    $s = strtolower(trim((string)$s));
    if ($s === 'critical') return 'Nghiem trong (Critical)';
    if ($s === 'high') return 'Cao (High)';
    if ($s === 'medium') return 'Trung binh (Medium)';
    if ($s === 'low') return 'Thap (Low)';
    return $s !== '' ? $s : 'N/A';
};
$date_str = date('d/m/Y H:i', strtotime($scan['scan_date']));
$filename = 'Bao-cao-quet-' . $scan['scan_type'] . '-' . $scan['id'] . '-' . date('Ymd-Hi', strtotime($scan['scan_date'])) . '.doc';

if ($format === 'word') {
    header('Content-Type: application/msword; charset=UTF-8');
    header('Content-Disposition: attachment; filename="' . $filename . '"');
    header('Cache-Control: no-cache');
    echo "<html xmlns:o='urn:schemas-microsoft-com:office:office' xmlns:w='urn:schemas-microsoft-com:office:word'><head><meta charset='UTF-8'></head><body>";
} else {
    echo "<!DOCTYPE html><html lang='vi'><head><meta charset='UTF-8'><title>Bao cao quet #" . $scan['id'] . "</title>"
        . "<link href='https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css' rel='stylesheet'>"
        . "<style>@media print { .no-print { display: none; } }</style></head><body class='bg-light'><div class='container mt-4'>"
        . "<div class='no-print mb-3'><button class='btn btn-primary' onclick='window.print()'>🖨️ In / Luu PDF</button> "
        . "<a class='btn btn-success' href='export_scan.php?scan_id=" . $scan['id'] . "&format=word'>⬇️ Tai ban Word (.doc)</a> "
        . "<a class='btn btn-secondary' href='history.php'>Quay lai Lich su</a></div>";
}
?>
<h1>Báo cáo kết quả quét bảo mật</h1>
<p><strong>Mã lần quét:</strong> #<?= $h($scan['id']) ?> &nbsp;|&nbsp; <strong>Loại:</strong> <?= $h($scan['scan_type']) ?> &nbsp;|&nbsp; <strong>Thời gian:</strong> <?= $h($date_str) ?></p>
<p><strong>Mục tiêu:</strong> <?= $h($scan['target']) ?></p>
<p><strong>Kết quả:</strong>
<?php if ($vuln_count > 0): ?>
    <span style="color:#c0392b;"><strong>Phát hiện <?= $vuln_count ?> lỗ hổng</strong></span>
<?php else: ?>
    <span style="color:#27ae60;"><strong>An toàn — không phát hiện lỗ hổng</strong></span>
<?php endif; ?>
</p>
<hr>
<?php if ($vuln_count === 0): ?>
    <p>Không phát hiện lỗ hổng trong lần quét này.</p>
<?php else: ?>
    <?php foreach ($vulns as $i => $v): ?>
        <h2><?= ($i + 1) ?>. <?= $h($v['type']) ?> (<?= $h($v['owasp']) ?>)</h2>
        <table border="1" cellpadding="6" cellspacing="0" style="border-collapse:collapse; width:100%;">
            <tr><td><strong>Mức độ</strong></td><td><?= $h($sev_label($v['severity'])) ?></td></tr>
            <tr><td><strong>CWE</strong></td><td><?= $h($v['cwe']) ?></td></tr>
            <tr><td><strong>Vị trí</strong></td><td>Dòng <?= $h($v['line']) ?></td></tr>
            <tr><td><strong>Giải thích</strong></td><td><?= $h($v['explain']) ?></td></tr>
            <?php if ($v['recommendation'] !== ''): ?>
            <tr><td><strong>Khuyến nghị</strong></td><td><?= $h($v['recommendation']) ?></td></tr>
            <?php endif; ?>
        </table>
        <?php if ($v['fixed_code'] !== ''): ?>
            <p><strong>Code an toàn:</strong></p>
            <pre style="background:#f4f4f4; padding:10px; white-space:pre-wrap;"><?= $h($v['fixed_code']) ?></pre>
        <?php endif; ?>
        <br>
    <?php endforeach; ?>
<?php endif; ?>
<p><em>Báo cáo được tạo tự động bởi AI Security Tool — Sprint 7.</em></p>
<?php
if ($format === 'word') {
    echo "</body></html>";
} else {
    echo "</div></body></html>";
}
