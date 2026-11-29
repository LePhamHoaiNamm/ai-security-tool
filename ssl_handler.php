<?php
// Sprint 7 — Module quet SSL/TLS (bo sung, nam trong Sprint 7 cung voi xuat bao cao).
// Kiem tra: chung chi het han / sap het han / tu ky / khong tin cay / sai hostname /
// thuat toan ky yeu (SHA-1, MD5), va cac phien ban TLS duoc bat (1.0/1.1 = loi thoi).
// Khong can thu vien ngoai — chi dung OpenSSL co san trong PHP/XAMPP.
// Ket qua luu vao scan_history dang SAST {has_vulnerability, vulnerabilities:[...]}
// de dashboard.php + export_scan.php doc duoc nhu cac lan quet SAST.
require 'db.php';

// Badge mau theo muc do (giong Sprint 6)
function severityBadge($severity) {
    $s = strtolower(trim($severity ?? ''));
    if ($s === 'high')   return "<span class='badge bg-danger'>High</span>";
    if ($s === 'medium') return "<span class='badge bg-warning text-dark'>Medium</span>";
    if ($s === 'low')    return "<span class='badge bg-info text-dark'>Low</span>";
    return "<span class='badge bg-secondary'>" . htmlspecialchars($severity ?? 'N/A') . "</span>";
}

// Tach host + port tu input (chap nhan "example.com", "https://example.com", "example.com:8443")
function parse_target($input) {
    $input = trim($input);
    if ($input === '') return [null, null, 'Chưa nhập tên miền.'];
    if (!preg_match('#^[a-z]+://#i', $input)) $input = 'https://' . $input;
    $parts = parse_url($input);
    $host = isset($parts['host']) ? strtolower(trim($parts['host'])) : '';
    $port = isset($parts['port']) ? (int)$parts['port'] : 443;
    if ($host === '' || $port < 1 || $port > 65535) return [null, null, 'Tên miền không hợp lệ. Ví dụ: example.com'];
    if (!preg_match('/^([a-z0-9]([a-z0-9-]*[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/', $host)
        && filter_var($host, FILTER_VALIDATE_IP) === false) {
        return [null, null, 'Tên miền không hợp lệ. Ví dụ: example.com'];
    }
    return [$host, $port, null];
}

// Thu bat tay TLS voi 1 phien ban cu the; tra ve resource chung chi (hoac null neu khong bat)
function probe_tls($host, $port, $method, $timeout = 6) {
    $ctx = stream_context_create(['ssl' => [
        'crypto_method' => $method,
        'verify_peer' => false,
        'verify_peer_name' => false,
        'allow_self_signed' => true,
        'SNI_enabled' => true,
        'peer_name' => $host,
        'capture_peer_cert' => true,
        // SECLEVEL=0: cho phep noi TLS 1.0/1.1 de phat hien may chu con bat chung.
        // OpenSSL 3 mac dinh chan TLS < 1.2; khong co dong nay thi khong bao gio
        // phat hien duoc may chu chi ho tro TLS 1.0 (se bao "khong ket noi duoc").
        'ciphers' => 'DEFAULT@SECLEVEL=0',
    ]]);
    $fp = @stream_socket_client("ssl://$host:$port", $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT, $ctx);
    if (!$fp) return null;
    $params = stream_context_get_params($ctx);
    $cert = $params['options']['ssl']['peer_certificate'] ?? null;
    fclose($fp);
    return $cert;
}

// Kiem tra hostname co khop CN/SAN cua chung chi khong (co ho tro wildcard *.example.com)
function hostname_matches_cert($host, $cert) {
    $names = [];
    if (!empty($cert['subject']['CN'])) $names[] = strtolower($cert['subject']['CN']);
    if (!empty($cert['extensions']['subjectAltName'])) {
        foreach (explode(',', $cert['extensions']['subjectAltName']) as $part) {
            $part = trim($part);
            if (stripos($part, 'DNS:') === 0) $names[] = strtolower(trim(substr($part, 4)));
        }
    }
    foreach ($names as $pattern) {
        if ($pattern === $host) return true;
        if (strpos($pattern, '*.') === 0 && substr_count($host, '.') === substr_count($pattern, '.')) {
            if (substr($host, strpos($host, '.')) === substr($pattern, 1)) return true;
        }
    }
    return false;
}

function render_head($title) {
    echo "<!DOCTYPE html><html><head><meta charset='UTF-8'><link href='https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css' rel='stylesheet'></head><body class='bg-light'><div class='container mt-5'>";
    echo "<h2>🔒 Quét SSL/TLS — Sprint 7</h2><hr>";
}

// --- Form nhap (GET) ---
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    render_head('Quét SSL/TLS');
    echo "<form method='POST' class='mb-3'><div class='input-group'>"
        . "<input type='text' name='target' class='form-control' placeholder='Nhập tên miền, ví dụ: google.com' required>"
        . "<button class='btn btn-primary' type='submit'>Quét SSL</button></div></form>"
        . "<p class='text-muted'>Kiểm tra chứng chỉ (hết hạn, tự ký, sai tên miền, thuật toán ký yếu) và các phiên bản TLS được bật. "
        . "Thử với <code>expired.badssl.com</code> (chứng chỉ hết hạn) hoặc <code>self-signed.badssl.com</code> (chứng chỉ tự ký) để xem thẻ đỏ.</p>"
        . "<a href='index.php' class='btn btn-secondary'>Quay lại Trang chủ</a>";
    echo "</div></body></html>";
    exit;
}

// --- Xu ly POST ---
set_time_limit(90);
list($host, $port, $err) = parse_target($_POST['target'] ?? '');
render_head('Quét SSL/TLS');
if ($err !== null) {
    echo "<div class='alert alert-danger'>❌ $err</div><a href='ssl_handler.php' class='btn btn-secondary'>Quay lại</a></div></body></html>";
    exit;
}

$methods = [];
if (defined('STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT')) $methods['TLS 1.0'] = STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT;
if (defined('STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT')) $methods['TLS 1.1'] = STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT;
if (defined('STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT')) $methods['TLS 1.2'] = STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT;
if (defined('STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT')) $methods['TLS 1.3'] = STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;

// Thu tung phien ban TLS (tu cao xuong thap) de lay chung chi + biet phien ban nao duoc bat
$accepted = [];
$cert_res = null;
foreach (array_reverse($methods, true) as $label => $method) {
    $c = probe_tls($host, $port, $method);
    if ($c !== null) {
        $accepted[] = $label;
        if ($cert_res === null) $cert_res = $c;
    }
}
// Thu lai tu thap len cao cho cac phien ban con thieu (neu ban cao nhat da lay duoc cert)
foreach ($methods as $label => $method) {
    if (!in_array($label, $accepted, true)) {
        if (probe_tls($host, $port, $method) !== null) $accepted[] = $label;
    }
}

if ($cert_res === null) {
    echo "<div class='alert alert-danger'>❌ Không kết nối được tới <strong>" . htmlspecialchars($host) . ":" . $port . "</strong> bằng TLS "
        . "(máy chủ không phản hồi, cổng đóng, hoặc không hỗ trợ SSL/TLS). Kiểm tra lại tên miền rồi thử lại.</div>"
        . "<a href='ssl_handler.php' class='btn btn-secondary'>Quay lại</a></div></body></html>";
    exit;
}

$cert = openssl_x509_parse($cert_res);
$now = time();
$valid_to = $cert['validTo_time_t'] ?? 0;
$valid_from = $cert['validFrom_time_t'] ?? 0;
$days_left = (int)floor(($valid_to - $now) / 86400);
$sig_alg = strtolower($cert['signatureTypeSN'] ?? ($cert['signatureTypeLN'] ?? ''));
$subject_cn = $cert['subject']['CN'] ?? '';
$issuer_cn = $cert['issuer']['CN'] ?? '';
$is_self_signed = ($subject_cn !== '' && $subject_cn === $issuer_cn);
$host_ok = hostname_matches_cert($host, $cert);

// Kiem tra do tin cay cua chain (verify_peer + verify_peer_name + SNI)
$trusted = false;
$ctx = stream_context_create(['ssl' => [
    'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT,
    'verify_peer' => true,
    'verify_peer_name' => true,
    'allow_self_signed' => false,
    'SNI_enabled' => true,
    'peer_name' => $host,
]]);
$fp = @stream_socket_client("ssl://$host:$port", $errno, $errstr, 6, STREAM_CLIENT_CONNECT, $ctx);
if ($fp) { $trusted = true; fclose($fp); }

// --- Lap danh sach phat hien (cung dang SAST de dashboard + export doc duoc) ---
$vulns = [];
$add = function ($type, $owasp, $cwe, $severity, $line, $explain, $recommendation, $fixed_code) use (&$vulns) {
    $vulns[] = ['type' => $type, 'owasp' => $owasp, 'cwe' => $cwe, 'severity' => $severity,
        'line' => $line, 'explain' => $explain, 'recommendation' => $recommendation, 'fixed_code' => $fixed_code];
};

if ($valid_to > 0 && $valid_to < $now) {
    $add('Chứng chỉ SSL đã hết hạn', 'A02:2021', 'CWE-295', 'High', 'Chứng chỉ',
        "Chứng chỉ hết hạn ngày " . date('d/m/Y', $valid_to) . " (đã quá " . abs($days_left) . " ngày). Trình duyệt sẽ chặn truy cập.",
        'Gia hạn chứng chỉ ngay lập tức, sau đó cài lại lên máy chủ.',
        "certbot renew --force-renewal\n# sau đó reload web server, ví dụ: systemctl reload apache2");
} elseif ($valid_to > 0 && $days_left <= 30) {
    $add('Chứng chỉ SSL sắp hết hạn', 'A02:2021', 'CWE-295', 'Medium', 'Chứng chỉ',
        "Chứng chỉ hết hạn ngày " . date('d/m/Y', $valid_to) . " (chỉ còn $days_left ngày).",
        'Gia hạn chứng chỉ trước ngày hết hạn, nên bật tự động gia hạn.',
        "certbot renew\n# đặt lịch cron tự động gia hạn, ví dụ: 0 3 * * * certbot renew --quiet");
}
if ($is_self_signed) {
    $add('Chứng chỉ tự ký (Self-signed)', 'A02:2021', 'CWE-295', 'High', 'Chứng chỉ',
        "Chứng chỉ do chính máy chủ tự ký (Subject = Issuer = $subject_cn), không qua CA nào. Trình duyệt báo không an toàn.",
        'Dùng chứng chỉ của CA tin cậy (ví dụ Let\'s Encrypt miễn phí) thay cho chứng chỉ tự ký.',
        "certbot --apache -d $host\n# hoặc: certbot --nginx -d $host");
} elseif (!$trusted && !$host_ok) {
    $add('Tên miền không khớp chứng chỉ', 'A02:2021', 'CWE-298', 'High', 'CN/SAN',
        "Tên miền $host không có trong CN/SAN của chứng chỉ (CN = $subject_cn). Trình duyệt báo lỗi tên miền.",
        'Cấp lại chứng chỉ đúng tên miền, gồm cả www nếu cần (SAN).',
        "certbot --apache -d $host -d www.$host");
} elseif (!$trusted && !($valid_to > 0 && $valid_to < $now)) {
    // (Het han da co phat hien rieng o tren, khong lap lai o day vi het han cung lam verify that bai)
    $add('Chuỗi chứng chỉ không được tin cậy', 'A02:2021', 'CWE-295', 'High', 'Chứng chỉ',
        "Chứng chỉ không được CA tin cậy xác thực (thiếu intermediate, sai chain hoặc CA lạ).",
        'Cài đủ chuỗi intermediate do CA cấp, kiểm tra lại bằng SSL Labs.',
        "# Kiểm tra chain tại: https://www.ssllabs.com/ssltest/analyze.html?d=$host");
}
if (in_array('TLS 1.0', $accepted, true)) {
    $add('Hỗ trợ TLS 1.0 (đã lỗi thời)', 'A02:2021', 'CWE-327', 'Medium', 'TLS 1.0',
        'Máy chủ vẫn chấp nhận TLS 1.0 — phiên bản này đã bị coi là không an toàn (BEAST, POODLE) và không đạt PCI DSS.',
        'Tắt TLS 1.0, chỉ bật TLS 1.2 trở lên.',
        "SSLProtocol -all +TLSv1.2 +TLSv1.3");
}
if (in_array('TLS 1.1', $accepted, true)) {
    $add('Hỗ trợ TLS 1.1 (đã lỗi thời)', 'A02:2021', 'CWE-327', 'Medium', 'TLS 1.1',
        'Máy chủ vẫn chấp nhận TLS 1.1 — phiên bản này đã bị coi là không an toàn và không đạt PCI DSS.',
        'Tắt TLS 1.1, chỉ bật TLS 1.2 trở lên.',
        "SSLProtocol -all +TLSv1.2 +TLSv1.3");
}
if (strpos($sig_alg, 'sha1') !== false || strpos($sig_alg, 'md5') !== false) {
    $add('Thuật toán ký yếu (' . strtoupper($sig_alg) . ')', 'A02:2021', 'CWE-327', 'High', 'Chứng chỉ',
        "Chứng chỉ dùng thuật toán ký $sig_alg — đã bị coi là không an toàn, có thể bị giả mạo chữ ký.",
        'Cấp lại chứng chỉ dùng SHA-256 trở lên.',
        "certbot --apache -d $host --key-type rsa --rsa-key-size 2048");
}
if (!in_array('TLS 1.2', $accepted, true) && !in_array('TLS 1.3', $accepted, true)) {
    $add('Không hỗ trợ TLS 1.2/1.3', 'A02:2021', 'CWE-326', 'High', 'TLS',
        'Máy chủ chỉ hỗ trợ các phiên bản TLS cũ, không có phiên bản an toàn nào (TLS 1.2/1.3).',
        'Bật TLS 1.2 và TLS 1.3 trên máy chủ.',
        "SSLProtocol -all +TLSv1.2 +TLSv1.3");
}

$vuln_count = count($vulns);
$result = ['has_vulnerability' => $vuln_count > 0, 'vulnerabilities' => $vulns];
$target_label = $host . ($port !== 443 ? ':' . $port : '');

// --- Luu vao DB ---
try {
    $stmt = $pdo->prepare("INSERT INTO scan_history (scan_type, target, vuln_count, details) VALUES (?, ?, ?, ?)");
    $stmt->execute(['SSL', $target_label, $vuln_count, json_encode($result)]);
    $scan_id = $pdo->lastInsertId();
} catch (Exception $e) {
    echo "<div class='alert alert-danger'>Lỗi lưu DB: " . htmlspecialchars($e->getMessage()) . "</div>";
    $scan_id = null;
}

// --- Hien thi ket qua (the do/xanh giong Sprint 6) ---
echo "<p><strong>Mục tiêu:</strong> " . htmlspecialchars($target_label)
    . " &nbsp;|&nbsp; <strong>Chứng chỉ:</strong> " . htmlspecialchars($subject_cn)
    . " &nbsp;|&nbsp; <strong>Hết hạn:</strong> " . ($valid_to > 0 ? date('d/m/Y', $valid_to) . " (còn $days_left ngày)" : 'N/A')
    . " &nbsp;|&nbsp; <strong>TLS được bật:</strong> " . htmlspecialchars(implode(', ', $accepted)) . "</p>";

if ($vuln_count === 0) {
    echo "<div class='alert alert-success'>✅ SSL an toàn! Chứng chỉ hợp lệ, còn hạn, khớp tên miền và chỉ bật TLS 1.2/1.3.</div>";
} else {
    $countHigh = $countMedium = $countLow = 0;
    foreach ($vulns as $v) {
        $s = strtolower(trim($v['severity'] ?? ''));
        if ($s === 'high') $countHigh++;
        elseif ($s === 'medium') $countMedium++;
        elseif ($s === 'low') $countLow++;
    }
    echo "<div class='alert alert-danger'>🔴 Phát hiện " . $vuln_count . " vấn đề: "
        . $countHigh . " Nghiêm trọng (High) &nbsp;|&nbsp; "
        . $countMedium . " Trung bình (Medium) &nbsp;|&nbsp; "
        . $countLow . " Thấp (Low)</div>";
    foreach ($vulns as $i => $vuln) {
        echo "<div class='card mb-4 border-danger shadow-sm'>";
        echo "<div class='card-header bg-danger text-white'><h5 class='mb-0'>🔴 " . htmlspecialchars($vuln['type']) . " (" . htmlspecialchars($vuln['owasp']) . ")</h5></div>";
        echo "<div class='card-body'>";
        echo "<p><strong>Vị trí:</strong> " . htmlspecialchars($vuln['line']) . "</p>";
        echo "<p><strong>CWE:</strong> " . htmlspecialchars($vuln['cwe'] ?? 'N/A') . " &nbsp;|&nbsp; <strong>Mức độ:</strong> " . severityBadge($vuln['severity'] ?? '') . "</p>";
        echo "<p><strong>Giải thích:</strong> " . htmlspecialchars($vuln['explain']) . "</p>";
        if (!empty($vuln['recommendation'])) {
            echo "<p><strong>Khuyến nghị:</strong> " . htmlspecialchars($vuln['recommendation']) . "</p>";
        }
        if (!empty($vuln['fixed_code'])) {
            echo "<div class='border border-success rounded p-3 mt-3' style='background:#eaf7ee;'>";
            echo "<div class='d-flex justify-content-between align-items-center mb-2'>";
            echo "<h6 class='mb-0 text-success'>✅ Giải pháp:</h6>";
            echo "<button class='btn btn-sm btn-success' onclick=\"copySafeCode('code-" . $i . "', this)\">📋 Copy</button>";
            echo "</div>";
            echo "<pre class='bg-dark text-light p-3 rounded mb-0'><code id='code-" . $i . "'>" . htmlspecialchars($vuln['fixed_code']) . "</code></pre>";
            echo "</div>";
        }
        echo "</div></div>";
    }
    echo "<script>
function copySafeCode(id, btn) {
    var text = document.getElementById(id).innerText;
    var done = function () { var old = btn.innerHTML; btn.innerHTML = '✅ Đã Copy!'; btn.disabled = true; setTimeout(function () { btn.innerHTML = old; btn.disabled = false; }, 2000); };
    var fail = function () { btn.innerHTML = '❌ Copy lỗi, thử lại'; setTimeout(function () { btn.innerHTML = '📋 Copy'; }, 2000); };
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done).catch(function () { fallbackCopy(text, done, fail); });
    } else { fallbackCopy(text, done, fail); }
}
function fallbackCopy(text, done, fail) {
    var ta = document.createElement('textarea'); ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); done(); } catch (e) { fail(); }
    document.body.removeChild(ta);
}
</script>";
}

if ($scan_id) {
    echo "<p><a class='btn btn-success' href='export_scan.php?scan_id=" . $scan_id . "&format=word'>⬇️ Xuất báo cáo Word</a> "
        . "<a class='btn btn-outline-primary' href='export_scan.php?scan_id=" . $scan_id . "&format=print'>🖨️ Xuất PDF</a></p>";
}
echo "<a href='ssl_handler.php' class='btn btn-primary mt-2'>Quét tên miền khác</a> "
    . "<a href='index.php' class='btn btn-secondary mt-2'>Quay lại Trang chủ</a>";
echo "</div></body></html>";
