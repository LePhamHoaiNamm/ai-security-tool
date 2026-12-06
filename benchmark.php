<?php
// benchmark.php — Kiểm tra sức khỏe Dataset & Tính Precision / Recall / F1 trên CSIC 2010
// Tự động lưu benchmark_last.json cho dashboard.php đọc.
require_once __DIR__ . '/analyzer.php';

@set_time_limit(300);
date_default_timezone_set('Asia/Ho_Chi_Minh');
header('Content-Type: text/html; charset=utf-8');

$csv_file = findDatasetFile(__DIR__ . '/dataset', 'csv', 'csic_database.csv');
$jsonl_file = findDatasetFile(__DIR__ . '/dataset', 'jsonl', 'WEB_APPLICATION_PAYLOADS.jsonl');
$sample_size = max(10, min(2000, (int)($_GET['n'] ?? 200)));

if (!$csv_file || !is_readable($csv_file)) {
    die("❌ Không tìm thấy dataset CSV trong thư mục dataset/");
}

// 1. Nạp và kiểm tra cả 2 Dataset thật (WEB_APPLICATION_PAYLOADS.jsonl + csic_database.csv)
$ds = loadCombinedDastDataset(__DIR__ . '/dataset', 500);
$jsonlAll = $jsonl_file ? getPayloadsFromDataset($jsonl_file, true) : [];
$jsonlAllGroups = [];
foreach ($jsonlAll as $it) {
    $g = $it['type'] ?: 'other';
    $jsonlAllGroups[$g] = ($jsonlAllGroups[$g] ?? 0) + 1;
}

// 2. Đọc mẫu cân bằng 50% Normal + 50% Anomalous từ CSIC 2010 (chuẩn 17 cột)
$handle = fopen($csv_file, 'r');
$header = fgetcsv($handle, 0, ',', '"', '\\');
$norm_samples = [];
$anom_samples = [];
$half = (int)floor($sample_size / 2);

while (($row = fgetcsv($handle, 0, ',', '"', '\\')) !== false && (count($norm_samples) < $half || count($anom_samples) < $half)) {
    if (count($row) < 17) continue;

    $label_0 = strtolower(trim((string)($row[0] ?? '')));
    $label_15 = trim((string)($row[15] ?? ''));
    $content = trim((string)($row[14] ?? ''));
    $url = trim((string)($row[16] ?? ''));
    $url = (string)preg_replace('/\s+HTTP\/[0-9.]+$/i', '', $url);

    $is_anom = (strpos($label_0, 'anom') !== false) || $label_15 === '1';
    $is_norm = (strpos($label_0, 'normal') !== false) || $label_15 === '0';

    // Trích toàn bộ tham số payload từ POST content hoặc URL query/path
    $parts = [];
    if ($content !== '' && strtolower($content) !== 'null') {
        $parts[] = $content;
    }
    $q = parse_url($url, PHP_URL_QUERY);
    if (is_string($q) && $q !== '') $parts[] = $q;
    $path = parse_url($url, PHP_URL_PATH);
    if (is_string($path) && preg_match('/\.\.|WEB-INF|passwd|win\.ini|~$/i', csicDecodeValue($path))) {
        $parts[] = $path;
    }
    if (empty($parts)) continue;
    $payload = implode('&', $parts);

    if ($is_anom && count($anom_samples) < $half) {
        $anom_samples[] = $payload;
    } elseif ($is_norm && count($norm_samples) < $half) {
        $norm_samples[] = $payload;
    }
}
fclose($handle);

$samples = array_merge(
    array_map(fn($p) => ['payload' => $p, 'truth' => true], $anom_samples),
    array_map(fn($p) => ['payload' => $p, 'truth' => false], $norm_samples)
);

// Đánh giá 1 request CSIC (kiểm tra từng giá trị tham số trong query/body)
function evalRegexRequest(string $rawPayload): bool {
    foreach (explode('&', $rawPayload) as $pair) {
        $eq = strpos($pair, '=');
        $val = ($eq !== false) ? substr($pair, $eq + 1) : $pair;
        if (csicInferAttackType($val) !== null) return true;
    }
    return csicInferAttackType($rawPayload) !== null;
}

$results = [
    'regex' => ['tp' => 0, 'fp' => 0, 'fn' => 0, 'tn' => 0],
    'ai' => ['tp' => 0, 'fp' => 0, 'fn' => 0, 'tn' => 0],
];
$runAi = (count($samples) <= 20);

foreach ($samples as $s) {
    $truth = $s['truth'];
    $payload = $s['payload'];

    $pred = evalRegexRequest($payload);
    if ($pred && $truth)        $results['regex']['tp']++;
    elseif ($pred && !$truth)   $results['regex']['fp']++;
    elseif (!$pred && $truth)   $results['regex']['fn']++;
    else                        $results['regex']['tn']++;

    if ($runAi) {
        $ai = callGroqAI($payload, [], 'request.txt');
        $ai_pred = isset($ai['has_vulnerability']) && $ai['has_vulnerability'] === true;
        if ($ai_pred && $truth)        $results['ai']['tp']++;
        elseif ($ai_pred && !$truth)   $results['ai']['fp']++;
        elseif (!$ai_pred && $truth)   $results['ai']['fn']++;
        else                           $results['ai']['tn']++;
    }
}

function calcMetrics(int $tp, int $fp, int $fn): array {
    $p = ($tp + $fp) > 0 ? $tp / ($tp + $fp) : 0;
    $r = ($tp + $fn) > 0 ? $tp / ($tp + $fn) : 0;
    $f = ($p + $r) > 0 ? 2 * $p * $r / ($p + $r) : 0;
    return ['p' => round($p * 100, 1), 'r' => round($r * 100, 1), 'f' => round($f * 100, 1)];
}

$r_stats = $results['regex'];
$r_m = calcMetrics($r_stats['tp'], $r_stats['fp'], $r_stats['fn']);
$a_m = $runAi ? calcMetrics($results['ai']['tp'], $results['ai']['fp'], $results['ai']['fn']) : null;

// Lưu benchmark_last.json cho dashboard.php
$benchData = [
    'run_at' => date('d/m/Y H:i:s'),
    'samples' => count($samples),
    'anom' => count($anom_samples),
    'norm' => count($norm_samples),
    'dataset' => [
        'jsonl_total_parsed' => count($jsonlAll),
        'jsonl_dast_patterns' => $ds['jsonl_count'],
        'csic_patterns' => $ds['csv_count'],
        'combined_patterns' => $ds['total_patterns'],
    ],
    'regex' => [
        'precision' => $r_m['p'],
        'recall' => $r_m['r'],
        'f1' => $r_m['f'],
        'tp' => $r_stats['tp'],
        'fp' => $r_stats['fp'],
        'fn' => $r_stats['fn'],
        'tn' => $r_stats['tn'],
    ],
];
if ($runAi && $a_m !== null) {
    $benchData['ai'] = [
        'precision' => $a_m['p'],
        'recall' => $a_m['r'],
        'f1' => $a_m['f'],
        'tp' => $results['ai']['tp'],
        'fp' => $results['ai']['fp'],
        'fn' => $results['ai']['fn'],
        'tn' => $results['ai']['tn'],
    ];
}
@file_put_contents(__DIR__ . '/benchmark_last.json', json_encode($benchData, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
?>
<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <title>Benchmark &amp; Kiểm tra Dataset — AI Security Tool</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.1/font/bootstrap-icons.css">
</head>
<body class="bg-light">
<div class="container py-5">
    <div class="d-flex flex-wrap justify-content-between align-items-center mb-4 gap-2">
        <div>
            <h2 class="fw-bold mb-1"><i class="bi bi-bar-chart-line text-primary me-2"></i>Benchmark &amp; Trạng thái Dataset</h2>
            <p class="text-muted mb-0">Đánh giá khả năng đọc Dataset và độ chính xác Precision / Recall / F1 trên tập CSIC 2010.</p>
        </div>
        <div class="d-flex gap-2">
            <a href="dashboard.php" class="btn btn-outline-secondary btn-sm"><i class="bi bi-grid me-1"></i>Dashboard</a>
            <a href="scan.php" class="btn btn-primary btn-sm"><i class="bi bi-search me-1"></i>Trang Quét</a>
        </div>
    </div>

    <!-- Kiểm tra sức khỏe Dataset -->
    <div class="card shadow-sm mb-4 border-success">
        <div class="card-header bg-success text-white fw-bold">
            <i class="bi bi-database-check me-2"></i>Trạng thái nạp Dataset (Hoạt động bình thường)
        </div>
        <div class="card-body">
            <div class="row g-3 text-center">
                <div class="col-md-3">
                    <div class="p-3 bg-light rounded border">
                        <div class="small text-muted">WEB_APPLICATION_PAYLOADS.jsonl</div>
                        <div class="fs-4 fw-bold text-success"><?= count($jsonlAll) ?> / 500</div>
                        <div class="small text-muted"><?= (int)$ds['jsonl_count'] ?> mẫu DAST khả dụng</div>
                    </div>
                </div>
                <div class="col-md-3">
                    <div class="p-3 bg-light rounded border">
                        <div class="small text-muted">CSIC 2010 CSV (17 cột)</div>
                        <div class="fs-4 fw-bold text-primary"><?= (int)$ds['csv_count'] ?></div>
                        <div class="small text-muted">mẫu tấn công đã biên dịch Regex</div>
                    </div>
                </div>
                <div class="col-md-3">
                    <div class="p-3 bg-light rounded border">
                        <div class="small text-muted">Tổng thư viện Lớp 1</div>
                        <div class="fs-4 fw-bold text-dark"><?= (int)$ds['total_patterns'] ?></div>
                        <div class="small text-muted">chữ ký chống trùng lặp</div>
                    </div>
                </div>
                <div class="col-md-3">
                    <div class="p-3 bg-light rounded border">
                        <div class="small text-muted">Mẫu Benchmark hiện tại</div>
                        <div class="fs-4 fw-bold text-info"><?= count($samples) ?></div>
                        <div class="small text-muted"><?= count($anom_samples) ?> anom + <?= count($norm_samples) ?> norm</div>
                    </div>
                </div>
            </div>
            <div class="mt-3 small">
                <strong>Phân bố nhóm tấn công trong thư viện Dataset:</strong>
                <?php foreach ($ds['groups'] as $g => $c): ?>
                    <span class="badge bg-primary bg-opacity-10 text-primary border me-1"><?= htmlspecialchars(strtoupper($g)) ?>: <?= (int)$c ?></span>
                <?php endforeach; ?>
                <br>
                <span class="text-muted">Chi tiết JSONL đầy đủ (500 mẫu): <?= htmlspecialchars(json_encode($jsonlAllGroups)) ?></span>
            </div>
        </div>
    </div>

    <!-- Kết quả Benchmark -->
    <div class="card shadow-sm mb-4">
        <div class="card-header bg-dark text-white fw-bold">Kết quả đánh giá trên <?= count($samples) ?> request CSIC 2010</div>
        <div class="card-body">
            <table class="table table-bordered align-middle mb-4">
                <thead class="table-light">
                    <tr>
                        <th>Chỉ số</th>
                        <th>Regex / Dataset (Lớp 1)</th>
                        <?php if ($runAi): ?><th>AI Groq (Lớp 2)</th><?php endif; ?>
                    </tr>
                </thead>
                <tbody>
                    <tr><td><strong>Precision</strong></td><td class="fw-bold text-primary"><?= $r_m['p'] ?>%</td><?php if ($runAi): ?><td class="fw-bold text-success"><?= $a_m['p'] ?>%</td><?php endif; ?></tr>
                    <tr><td><strong>Recall</strong></td><td class="fw-bold text-primary"><?= $r_m['r'] ?>%</td><?php if ($runAi): ?><td class="fw-bold text-success"><?= $a_m['r'] ?>%</td><?php endif; ?></tr>
                    <tr><td><strong>F1-Score</strong></td><td class="fw-bold text-primary"><?= $r_m['f'] ?>%</td><?php if ($runAi): ?><td class="fw-bold text-success"><?= $a_m['f'] ?>%</td><?php endif; ?></tr>
                </tbody>
            </table>

            <h5 class="fw-bold mb-3">Confusion Matrix (Lớp 1)</h5>
            <table class="table table-bordered table-sm text-center" style="max-width:460px;">
                <thead class="table-light">
                    <tr><th></th><th>Dự đoán: Tấn công</th><th>Dự đoán: An toàn</th></tr>
                </thead>
                <tbody>
                    <tr><th>Thực tế: Tấn công</th><td class="bg-success text-white fw-bold">TP = <?= $r_stats['tp'] ?></td><td class="bg-danger text-white fw-bold">FN = <?= $r_stats['fn'] ?></td></tr>
                    <tr><th>Thực tế: An toàn</th><td class="bg-warning fw-bold">FP = <?= $r_stats['fp'] ?></td><td class="bg-secondary text-white fw-bold">TN = <?= $r_stats['tn'] ?></td></tr>
                </tbody>
            </table>

            <div class="d-flex flex-wrap gap-2 mt-4">
                <a href="benchmark.php?n=20" class="btn btn-primary btn-sm">Chạy 20 mẫu (có AI)</a>
                <a href="benchmark.php?n=200" class="btn btn-outline-primary btn-sm">Chạy 200 mẫu (Lớp 1)</a>
                <a href="benchmark.php?n=1000" class="btn btn-outline-dark btn-sm">Chạy 1000 mẫu (Lớp 1)</a>
            </div>
        </div>
    </div>
</div>
</body>
</html>
