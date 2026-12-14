<?php
/**
 * Kịch bản 02 (PHP - Vulnerable): OS Command Injection + Dynamic Code Execution (eval)
 * Mức độ dự kiến: Critical (Command Injection), Critical (Code Injection)
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('Test fixture only');
}

function demo_network_ping_vulnerable(): string {
    $host = $_GET['host'] ?? '127.0.0.1';

    // Lỗ hổng Critical (A03:2021): Truyền trực tiếp đầu vào người dùng vào shell_exec()
    $output = shell_exec("ping -c 1 " . $host);
    return (string)$output;
}

function demo_calc_expression_vulnerable() {
    $expr = $_POST['formula'] ?? '1+1';

    // Lỗ hổng Critical (A03:2021): Thực thi mã PHP động từ dữ liệu người dùng bằng eval()
    $result = eval("return " . $expr . ";");
    return $result;
}
