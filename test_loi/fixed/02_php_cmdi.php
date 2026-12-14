<?php
/**
 * Kịch bản 02 (PHP - Fixed): Đã khắc phục OS Command Injection (shell_exec) và Code Injection (eval).
 * Biện pháp áp dụng:
 *   1. Kiểm tra định dạng IP hợp lệ bằng filter_var() và dùng kiểm tra cổng TCP/DNS gốc PHP thay cho shell_exec().
 *   2. Thay thế eval() bằng bộ tính toán an toàn chỉ chấp nhận toán tử số học được phép.
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('Test fixture only');
}

function demo_network_ping_fixed(): string {
    $rawHost = trim((string)($_GET['host'] ?? '127.0.0.1'));
    $validIp = filter_var($rawHost, FILTER_VALIDATE_IP);
    if ($validIp === false) {
        return 'Địa chỉ IP không hợp lệ.';
    }

    // Đã vá Critical (CMDi): Không gọi shell_exec(); kiểm tra kết nối trực tiếp bằng API mạng PHP
    $errno = 0;
    $errstr = '';
    $conn = @fsockopen($validIp, 80, $errno, $errstr, 2);
    if ($conn) {
        fclose($conn);
        return 'Host reachable: ' . $validIp;
    }
    return 'Host unreachable: ' . $validIp;
}

function demo_calc_expression_fixed(): float {
    $a = (float)($_POST['a'] ?? 0);
    $b = (float)($_POST['b'] ?? 0);
    $op = (string)($_POST['op'] ?? '+');

    // Đã vá Critical (Code Injection): Loại bỏ eval(), dùng switch whitelist toán tử
    switch ($op) {
        case '+': return $a + $b;
        case '-': return $a - $b;
        case '*': return $a * $b;
        case '/': return ($b != 0.0) ? ($a / $b) : 0.0;
        default:  throw new InvalidArgumentException('Toán tử không hợp lệ.');
    }
}
