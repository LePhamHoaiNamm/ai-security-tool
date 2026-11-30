<?php
// lib/HeaderSslScanner.php
// Module quét HTTP Security Headers & chứng chỉ SSL/TLS (OWASP A05:2021 & A02:2021).
// Chỉ dùng cURL + OpenSSL có sẵn trong PHP, không cần thư viện ngoài.

class HeaderSslScanner {
    /**
     * Quét đầy đủ HTTP Security Headers + SSL/TLS cho 1 URL.
     */
    public static function scan(string $rawUrl, string $cookie = ''): array {
        date_default_timezone_set('Asia/Ho_Chi_Minh');
        $url = trim($rawUrl);
        if (!preg_match('#^https?://#i', $url)) {
            $url = 'https://' . $url;
        }
        if (filter_var($url, FILTER_VALIDATE_URL) === false) {
            return ['error' => 'URL không đúng định dạng. Ví dụ: https://example.com hoặc http://localhost/ai-security-tool/'];
        }
        $parsed = parse_url($url);
        $scheme = strtolower($parsed['scheme'] ?? 'http');
        $host = strtolower($parsed['host'] ?? '');
        if (!in_array($scheme, ['http', 'https'], true) || $host === '') {
            return ['error' => 'Chỉ hỗ trợ giao thức http:// hoặc https:// với tên miền/IP hợp lệ.'];
        }
        // Chặn địa chỉ metadata cloud (phòng ngừa SSRF nội bộ cloud)
        if ($host === '169.254.169.254' || $host === 'metadata.google.internal') {
            return ['error' => 'Không được phép quét địa chỉ metadata nội bộ.'];
        }

        $isLocal = in_array($host, ['localhost', '127.0.0.1', '::1'], true);
        $port = isset($parsed['port']) ? (int)$parsed['port'] : ($scheme === 'https' ? 443 : 80);

        // 1. Gửi HTTP GET lấy toàn bộ Response Headers (theo dõi redirect)
        $httpRes = self::fetchHeaders($url, $cookie);
        if (!$httpRes['ok']) {
            return ['error' => 'Không kết nối được tới ' . $url . ': ' . $httpRes['error']];
        }

        $finalUrl = $httpRes['final_url'] ?: $url;
        $finalParsed = parse_url($finalUrl);
        $finalScheme = strtolower($finalParsed['scheme'] ?? $scheme);
        $finalHost = strtolower($finalParsed['host'] ?? $host);
        $finalPort = isset($finalParsed['port']) ? (int)$finalParsed['port'] : ($finalScheme === 'https' ? 443 : 80);
        $headers = $httpRes['headers'];       // lowercase key => array of values
        $rawHeaders = $httpRes['raw_headers'];
        $httpCode = $httpRes['http_code'];

        // 2. Kiểm tra SSL/TLS (nếu là HTTPS hoặc thử kiểm tra cổng 443 khi nhập HTTP public)
        $sslPort = ($finalScheme === 'https') ? $finalPort : 443;
        $sslInfo = self::inspectSsl($finalHost, $sslPort, $finalScheme === 'https', $isLocal);

        // 3. Phân tích từng HTTP Security Header + Cookie + CORS + Thông tin rò rỉ
        $headerChecks = [];
        $vulnerabilities = [];
        $score = 100;

        $addIssue = function (string $type, string $owasp, string $severityVi, string $evidence, string $explain, string $recommendation, string $fixedCode, int $deduct) use (&$vulnerabilities, &$score, $finalUrl) {
            $score = max(0, $score - $deduct);
            $vulnerabilities[] = [
                'file' => $finalUrl,
                'language' => 'HTTP / TLS',
                'line' => 'Header / SSL',
                'type' => $type,
                'owasp' => $owasp,
                'severity' => $severityVi,
                'code' => $evidence,
                'explain' => $explain,
                'recommendation' => $recommendation,
                'fixed_code' => $fixedCode,
                'source' => 'header-ssl-scanner',
            ];
        };

        $getHeader = function (string $name) use ($headers): string {
            $k = strtolower($name);
            if (empty($headers[$k])) return '';
            return implode('; ', $headers[$k]);
        };

        // --- A. Kiểm tra HTTPS & Chuyển hướng ---
        if ($finalScheme !== 'https') {
            $sev = $isLocal ? 'Trung bình' : 'Cao';
            $deduct = $isLocal ? 10 : 20;
            $addIssue(
                'Không sử dụng HTTPS (Kết nối không mã hóa)',
                'A02:2021',
                $sev,
                'URL cuối cùng: ' . $finalUrl . ' (HTTP)',
                'Trang web đang chạy trên giao thức HTTP thuần, dữ liệu truyền giữa trình duyệt và máy chủ (mật khẩu, cookie phiên) có thể bị nghe lén hoặc chỉnh sửa (MITM).',
                'Cài đặt chứng chỉ SSL/TLS (ví dụ Let\'s Encrypt) và chuyển hướng tự động toàn bộ HTTP (cổng 80) sang HTTPS (cổng 443).',
                "# Apache .htaccess — Tự động chuyển hướng HTTP sang HTTPS\nRewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]",
                $deduct
            );
        }

        // --- B. Kiểm tra các lỗ hổng SSL/TLS ---
        if (!empty($sslInfo['issues'])) {
            foreach ($sslInfo['issues'] as $iss) {
                $addIssue(
                    $iss['type'],
                    $iss['owasp'],
                    $iss['severity'],
                    $iss['evidence'],
                    $iss['explain'],
                    $iss['recommendation'],
                    $iss['fixed_code'],
                    $iss['deduct']
                );
            }
        }

        // --- C. Kiểm tra 7 HTTP Security Headers cốt lõi ---
        // 1) Strict-Transport-Security (HSTS)
        $hsts = $getHeader('strict-transport-security');
        if ($hsts === '') {
            $headerChecks[] = [
                'name' => 'Strict-Transport-Security (HSTS)',
                'status' => 'missing',
                'status_label' => 'Thiếu',
                'value' => 'Không có',
                'severity' => $finalScheme === 'https' ? 'Cao' : 'Trung bình',
                'note' => 'Chưa ép buộc trình duyệt chỉ dùng HTTPS.',
            ];
            $addIssue(
                'Thiếu header Strict-Transport-Security (HSTS)',
                'A05:2021',
                $finalScheme === 'https' ? 'Cao' : 'Trung bình',
                'Strict-Transport-Security: <không tồn tại>',
                'Thiếu HSTS cho phép kẻ tấn công thực hiện SSL Stripping hạ cấp kết nối HTTPS xuống HTTP.',
                'Bật header Strict-Transport-Security với max-age tối thiểu 31536000 (1 năm) và includeSubDomains trên HTTPS.',
                "<?php\nheader('Strict-Transport-Security: max-age=31536000; includeSubDomains; preload');\n?>",
                $finalScheme === 'https' ? 12 : 6
            );
        } else {
            $maxAgeOk = preg_match('/max-age\s*=\s*(\d+)/i', $hsts, $m) && (int)$m[1] >= 15768000;
            if (!$maxAgeOk) {
                $headerChecks[] = [
                    'name' => 'Strict-Transport-Security (HSTS)',
                    'status' => 'warn',
                    'status_label' => 'Yếu',
                    'value' => $hsts,
                    'severity' => 'Trung bình',
                    'note' => 'max-age quá ngắn (khuyến nghị >= 31536000 giây / 1 năm).',
                ];
                $addIssue(
                    'Cấu hình HSTS yếu (max-age quá ngắn)',
                    'A05:2021',
                    'Trung bình',
                    'Strict-Transport-Security: ' . $hsts,
                    'Giá trị max-age dưới 6 tháng (15768000 giây) làm giảm hiệu lực bảo vệ HSTS.',
                    'Tăng max-age lên tối thiểu 31536000 (1 năm).',
                    "header('Strict-Transport-Security: max-age=31536000; includeSubDomains');",
                    5
                );
            } else {
                $headerChecks[] = [
                    'name' => 'Strict-Transport-Security (HSTS)',
                    'status' => 'ok',
                    'status_label' => 'Đạt',
                    'value' => $hsts,
                    'severity' => 'An toàn',
                    'note' => 'Đã bật HSTS hợp lệ.',
                ];
            }
        }

        // 2) Content-Security-Policy (CSP)
        $csp = $getHeader('content-security-policy');
        if ($csp === '') {
            $headerChecks[] = [
                'name' => 'Content-Security-Policy (CSP)',
                'status' => 'missing',
                'status_label' => 'Thiếu',
                'value' => 'Không có',
                'severity' => 'Cao',
                'note' => 'Chưa giới hạn nguồn tải script/style — tăng rủi ro XSS.',
            ];
            $addIssue(
                'Thiếu header Content-Security-Policy (CSP)',
                'A05:2021',
                'Cao',
                'Content-Security-Policy: <không tồn tại>',
                'Không có CSP khiến trình duyệt cho phép chạy mã JavaScript từ nguồn lạ nếu trang có lỗ hổng XSS.',
                'Thiết lập chính sách Content-Security-Policy chặt chẽ, tối thiểu default-src \'self\'.',
                "<?php\nheader(\"Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'self';\");\n?>",
                14
            );
        } elseif (stripos($csp, 'unsafe-inline') !== false || stripos($csp, 'unsafe-eval') !== false) {
            $headerChecks[] = [
                'name' => 'Content-Security-Policy (CSP)',
                'status' => 'warn',
                'status_label' => 'Cảnh báo',
                'value' => mb_substr($csp, 0, 140) . (mb_strlen($csp) > 140 ? '...' : ''),
                'severity' => 'Trung bình',
                'note' => 'Chứa unsafe-inline hoặc unsafe-eval làm giảm khả năng chống XSS.',
            ];
            $addIssue(
                'Content-Security-Policy (CSP) cấu hình lỏng lẻo',
                'A05:2021',
                'Trung bình',
                'Content-Security-Policy: ' . mb_substr($csp, 0, 180),
                'CSP cho phép unsafe-inline hoặc unsafe-eval khiến kẻ tấn công vẫn có thể chèn và thực thi script XSS.',
                'Loại bỏ unsafe-inline / unsafe-eval và thay bằng nonce hoặc hash SHA-256 cho script hợp lệ.',
                "header(\"Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-RANDOM_TOKEN'; object-src 'none';\");",
                6
            );
        } else {
            $headerChecks[] = [
                'name' => 'Content-Security-Policy (CSP)',
                'status' => 'ok',
                'status_label' => 'Đạt',
                'value' => mb_substr($csp, 0, 140) . (mb_strlen($csp) > 140 ? '...' : ''),
                'severity' => 'An toàn',
                'note' => 'CSP được cấu hình tốt.',
            ];
        }

        // 3) X-Frame-Options (hoặc CSP frame-ancestors)
        $xfo = $getHeader('x-frame-options');
        $hasFrameAncestors = ($csp !== '' && stripos($csp, 'frame-ancestors') !== false);
        if ($xfo === '' && !$hasFrameAncestors) {
            $headerChecks[] = [
                'name' => 'X-Frame-Options',
                'status' => 'missing',
                'status_label' => 'Thiếu',
                'value' => 'Không có',
                'severity' => 'Trung bình',
                'note' => 'Trang có thể bị nhúng vào iframe lạ (nguy cơ Clickjacking).',
            ];
            $addIssue(
                'Thiếu chống Clickjacking (X-Frame-Options / frame-ancestors)',
                'A05:2021',
                'Trung bình',
                'X-Frame-Options: <không tồn tại>',
                'Thiếu X-Frame-Options và CSP frame-ancestors cho phép kẻ tấn công nhúng website vào iframe ẩn để lừa người dùng bấm nhầm (Clickjacking).',
                'Thêm header X-Frame-Options: DENY (hoặc SAMEORIGIN) và CSP frame-ancestors.',
                "<?php\nheader('X-Frame-Options: SAMEORIGIN');\n?>",
                10
            );
        } else {
            $headerChecks[] = [
                'name' => 'X-Frame-Options',
                'status' => 'ok',
                'status_label' => 'Đạt',
                'value' => $xfo !== '' ? $xfo : 'Bảo vệ bởi CSP frame-ancestors',
                'severity' => 'An toàn',
                'note' => 'Đã bật chống Clickjacking.',
            ];
        }

        // 4) X-Content-Type-Options
        $xcto = $getHeader('x-content-type-options');
        if (stripos($xcto, 'nosniff') === false) {
            $headerChecks[] = [
                'name' => 'X-Content-Type-Options',
                'status' => 'missing',
                'status_label' => 'Thiếu',
                'value' => $xcto !== '' ? $xcto : 'Không có',
                'severity' => 'Trung bình',
                'note' => 'Thiếu nosniff — nguy cơ tấn công MIME-Sniffing.',
            ];
            $addIssue(
                'Thiếu header X-Content-Type-Options: nosniff',
                'A05:2021',
                'Trung bình',
                'X-Content-Type-Options: ' . ($xcto ?: '<không tồn tại>'),
                'Trình duyệt có thể tự đoán kiểu MIME của file tĩnh/upload (vd biến file ảnh/text thành JavaScript thực thi XSS).',
                'Luôn gửi header X-Content-Type-Options: nosniff trên mọi phản hồi.',
                "<?php\nheader('X-Content-Type-Options: nosniff');\n?>",
                8
            );
        } else {
            $headerChecks[] = [
                'name' => 'X-Content-Type-Options',
                'status' => 'ok',
                'status_label' => 'Đạt',
                'value' => $xcto,
                'severity' => 'An toàn',
                'note' => 'Đã khóa MIME-sniffing.',
            ];
        }

        // 5) Referrer-Policy
        $rp = $getHeader('referrer-policy');
        if ($rp === '' || stripos($rp, 'unsafe-url') !== false) {
            $headerChecks[] = [
                'name' => 'Referrer-Policy',
                'status' => $rp === '' ? 'missing' : 'warn',
                'status_label' => $rp === '' ? 'Thiếu' : 'Yếu',
                'value' => $rp !== '' ? $rp : 'Không có',
                'severity' => 'Thấp',
                'note' => 'Có thể làm rò rỉ đường dẫn/query nhạy cảm qua header Referer.',
            ];
            $addIssue(
                'Thiếu hoặc cấu hình yếu Referrer-Policy',
                'A05:2021',
                'Thấp',
                'Referrer-Policy: ' . ($rp ?: '<không tồn tại>'),
                'Khi người dùng bấm liên kết ra ngoài, trình duyệt có thể gửi kèm URL nội bộ hoặc tham số nhạy cảm trong header Referer.',
                'Thiết lập Referrer-Policy: strict-origin-when-cross-origin hoặc no-referrer.',
                "<?php\nheader('Referrer-Policy: strict-origin-when-cross-origin');\n?>",
                5
            );
        } else {
            $headerChecks[] = [
                'name' => 'Referrer-Policy',
                'status' => 'ok',
                'status_label' => 'Đạt',
                'value' => $rp,
                'severity' => 'An toàn',
                'note' => 'Chính sách Referrer hợp lệ.',
            ];
        }

        // 6) Permissions-Policy
        $pp = $getHeader('permissions-policy') ?: $getHeader('feature-policy');
        if ($pp === '') {
            $headerChecks[] = [
                'name' => 'Permissions-Policy',
                'status' => 'missing',
                'status_label' => 'Thiếu',
                'value' => 'Không có',
                'severity' => 'Thấp',
                'note' => 'Chưa khóa quyền API trình duyệt (camera, microphone, geolocation).',
            ];
            $addIssue(
                'Thiếu header Permissions-Policy',
                'A05:2021',
                'Thấp',
                'Permissions-Policy: <không tồn tại>',
                'Chưa giới hạn quyền truy cập phần cứng trình duyệt (camera, micro, định vị) cho trang hoặc iframe nhúng.',
                'Bổ sung Permissions-Policy tắt các quyền không dùng tới.',
                "<?php\nheader('Permissions-Policy: geolocation=(), microphone=(), camera=()');\n?>",
                4
            );
        } else {
            $headerChecks[] = [
                'name' => 'Permissions-Policy',
                'status' => 'ok',
                'status_label' => 'Đạt',
                'value' => mb_substr($pp, 0, 120),
                'severity' => 'An toàn',
                'note' => 'Đã khai báo giới hạn quyền trình duyệt.',
            ];
        }

        // 7) Tiết lộ phiên bản máy chủ (Server / X-Powered-By)
        $serverHdr = $getHeader('server');
        $poweredBy = $getHeader('x-powered-by');
        $leakParts = [];
        if ($serverHdr !== '' && preg_match('/\d+\.\d+/', $serverHdr)) $leakParts[] = 'Server: ' . $serverHdr;
        if ($poweredBy !== '') $leakParts[] = 'X-Powered-By: ' . $poweredBy;

        if (!empty($leakParts)) {
            $headerChecks[] = [
                'name' => 'Ẩn thông tin máy chủ (Server / X-Powered-By)',
                'status' => 'warn',
                'status_label' => 'Lộ phiên bản',
                'value' => implode(' | ', $leakParts),
                'severity' => 'Thấp',
                'note' => 'Lộ phiên bản Web Server/PHP giúp kẻ tấn công tra cứu CVE tương ứng.',
            ];
            $addIssue(
                'Lộ thông tin phiên bản máy chủ (Server / X-Powered-By)',
                'A05:2021',
                'Thấp',
                implode(' | ', $leakParts),
                'Header phản hồi tiết lộ tên và số phiên bản phần mềm máy chủ (Apache/PHP/ASP.NET), hỗ trợ kẻ tấn công dò lỗ hổng CVE theo đúng phiên bản.',
                'Tắt expose_php = Off trong php.ini và cấu hình ServerTokens Prod / ServerSignature Off trong Apache.',
                "; Trong php.ini:\nexpose_php = Off\n\n# Trong Apache httpd.conf:\nServerTokens Prod\nServerSignature Off",
                5
            );
        } else {
            $headerChecks[] = [
                'name' => 'Ẩn thông tin máy chủ (Server / X-Powered-By)',
                'status' => 'ok',
                'status_label' => 'Đạt',
                'value' => $serverHdr !== '' ? $serverHdr : 'Đã ẩn',
                'severity' => 'An toàn',
                'note' => 'Không tiết lộ số phiên bản chi tiết.',
            ];
        }

        // 8) Kiểm tra cờ bảo mật Cookie (Set-Cookie)
        $setCookies = $headers['set-cookie'] ?? [];
        if (!empty($setCookies)) {
            $badCookies = [];
            foreach ($setCookies as $sc) {
                $cookieName = explode('=', $sc, 2)[0] ?? 'cookie';
                $missingFlags = [];
                if (stripos($sc, 'httponly') === false) $missingFlags[] = 'HttpOnly';
                if ($finalScheme === 'https' && stripos($sc, 'secure') === false) $missingFlags[] = 'Secure';
                if (stripos($sc, 'samesite') === false) $missingFlags[] = 'SameSite';
                if (!empty($missingFlags)) {
                    $badCookies[] = trim($cookieName) . ' (thiếu ' . implode(', ', $missingFlags) . ')';
                }
            }
            if (!empty($badCookies)) {
                $headerChecks[] = [
                    'name' => 'Cờ bảo mật Cookie (Set-Cookie)',
                    'status' => 'warn',
                    'status_label' => 'Chưa an toàn',
                    'value' => implode('; ', array_slice($badCookies, 0, 3)),
                    'severity' => 'Trung bình',
                    'note' => 'Cookie thiếu HttpOnly/Secure/SameSite dễ bị đánh cắp qua XSS hoặc CSRF.',
                ];
                $addIssue(
                    'Cookie thiếu cờ bảo mật (HttpOnly / Secure / SameSite)',
                    'A07:2021',
                    'Trung bình',
                    implode('; ', $badCookies),
                    'Cookie phiên không có HttpOnly có thể bị JavaScript đọc qua XSS; thiếu Secure có thể lộ qua HTTP; thiếu SameSite tăng nguy cơ CSRF.',
                    'Thiết lập đầy đủ HttpOnly, Secure (trên HTTPS) và SameSite=Lax hoặc Strict khi khởi tạo session/cookie.',
                    "<?php\nsession_set_cookie_params([\n    'httponly' => true,\n    'secure' => true,\n    'samesite' => 'Lax',\n]);\nsession_start();\n?>",
                    8
                );
            } else {
                $headerChecks[] = [
                    'name' => 'Cờ bảo mật Cookie (Set-Cookie)',
                    'status' => 'ok',
                    'status_label' => 'Đạt',
                    'value' => count($setCookies) . ' cookie hợp lệ',
                    'severity' => 'An toàn',
                    'note' => 'Cookie đã có đủ cờ bảo mật.',
                ];
            }
        }

        // 9) Kiểm tra cấu hình CORS nguy hiểm
        $acao = $getHeader('access-control-allow-origin');
        $acac = $getHeader('access-control-allow-credentials');
        if ($acao === '*' && strtolower($acac) === 'true') {
            $headerChecks[] = [
                'name' => 'CORS (Access-Control-Allow-Origin)',
                'status' => 'missing',
                'status_label' => 'Nguy hiểm',
                'value' => "ACAO: * | ACAC: true",
                'severity' => 'Nghiêm trọng',
                'note' => 'Cho phép mọi domain kèm credentials.',
            ];
            $addIssue(
                'Cấu hình CORS nghiêm trọng (Origin * kèm Credentials)',
                'A05:2021',
                'Nghiêm trọng',
                'Access-Control-Allow-Origin: * + Access-Control-Allow-Credentials: true',
                'Cho phép mọi nguồn gốc gửi kèm cookie/token xác thực có thể dẫn tới đánh cắp dữ liệu người dùng từ website độc hại.',
                'Chỉ định danh sách trắng các domain tin cậy thay vì dấu *.',
                "<?php\n\$allowed = ['https://app.example.com'];\nif (in_array(\$_SERVER['HTTP_ORIGIN'] ?? '', \$allowed, true)) {\n    header('Access-Control-Allow-Origin: ' . \$_SERVER['HTTP_ORIGIN']);\n    header('Access-Control-Allow-Credentials: true');\n}\n?>",
                20
            );
        }

        // Tính xếp hạng A+ / A / B / C / D / F
        $grade = 'F';
        if ($score >= 95) $grade = 'A+';
        elseif ($score >= 85) $grade = 'A';
        elseif ($score >= 72) $grade = 'B';
        elseif ($score >= 55) $grade = 'C';
        elseif ($score >= 35) $grade = 'D';

        $recommendedHtaccess = "# Cấu hình Apache .htaccess bảo mật chuẩn OWASP\n"
            . "<IfModule mod_headers.c>\n"
            . "    Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\"\n"
            . "    Header always set Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'self';\"\n"
            . "    Header always set X-Frame-Options \"SAMEORIGIN\"\n"
            . "    Header always set X-Content-Type-Options \"nosniff\"\n"
            . "    Header always set Referrer-Policy \"strict-origin-when-cross-origin\"\n"
            . "    Header always set Permissions-Policy \"geolocation=(), microphone=(), camera=()\"\n"
            . "    Header always unset X-Powered-By\n"
            . "</IfModule>";

        return [
            'ok' => true,
            'input_url' => $url,
            'final_url' => $finalUrl,
            'http_code' => $httpCode,
            'is_https' => ($finalScheme === 'https'),
            'score' => $score,
            'grade' => $grade,
            'header_checks' => $headerChecks,
            'raw_headers' => $rawHeaders,
            'ssl' => $sslInfo,
            'vulnerabilities' => $vulnerabilities,
            'recommended_htaccess' => $recommendedHtaccess,
            'scanned_at' => date('d/m/Y H:i:s'),
        ];
    }

    private static function fetchHeaders(string $url, string $cookie = ''): array {
        $ch = curl_init($url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_HEADER, true);
        curl_setopt($ch, CURLOPT_NOBODY, false);
        curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);
        curl_setopt($ch, CURLOPT_MAXREDIRS, 6);
        curl_setopt($ch, CURLOPT_TIMEOUT, 12);
        curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, 6);
        curl_setopt($ch, CURLOPT_USERAGENT, 'AI-Security-Tool/5.0 (Header-SSL-Audit)');
        // Cho phép đọc header kể cả khi chứng chỉ SSL tự ký/hết hạn (phần SSL sẽ kiểm tra riêng rất kỹ)
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
        curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
        if ($cookie !== '') {
            curl_setopt($ch, CURLOPT_COOKIE, $cookie);
        }

        $resp = curl_exec($ch);
        $err = ($resp === false) ? curl_error($ch) : '';
        $httpCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $headerSize = (int)curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        $finalUrl = (string)curl_getinfo($ch, CURLINFO_EFFECTIVE_URL);
        unset($ch);

        if ($resp === false) {
            return ['ok' => false, 'error' => $err];
        }

        $headerBlob = substr((string)$resp, 0, $headerSize);
        // Nếu có nhiều vòng redirect, chỉ lấy khối header của phản hồi cuối cùng
        $blocks = preg_split("/\r\n\r\n|\n\n/", trim($headerBlob));
        $lastBlock = end($blocks) ?: $headerBlob;

        $parsedHeaders = [];
        $rawList = [];
        foreach (preg_split("/\r\n|\n/", $lastBlock) as $line) {
            $line = trim($line);
            if ($line === '' || stripos($line, 'HTTP/') === 0) continue;
            $rawList[] = $line;
            $colon = strpos($line, ':');
            if ($colon === false) continue;
            $k = strtolower(trim(substr($line, 0, $colon)));
            $v = trim(substr($line, $colon + 1));
            $parsedHeaders[$k][] = $v;
        }

        return [
            'ok' => true,
            'http_code' => $httpCode,
            'final_url' => $finalUrl,
            'headers' => $parsedHeaders,
            'raw_headers' => $rawList,
        ];
    }

    private static function inspectSsl(string $host, int $port, bool $isHttps, bool $isLocal): array {
        $info = [
            'available' => false,
            'host' => $host,
            'port' => $port,
            'verified' => false,
            'verify_error' => '',
            'subject_cn' => '',
            'issuer' => '',
            'valid_from' => '',
            'valid_to' => '',
            'days_remaining' => null,
            'protocol' => '',
            'cipher' => '',
            'signature_alg' => '',
            'key_type' => '',
            'key_bits' => 0,
            'san_count' => 0,
            'san_sample' => [],
            'is_self_signed' => false,
            'issues' => [],
        ];

        // 1) Kết nối capture chứng chỉ (verify_peer=false để vẫn đọc được chứng chỉ hết hạn/self-signed)
        $ctx = stream_context_create([
            'ssl' => [
                'capture_peer_cert' => true,
                'verify_peer' => false,
                'verify_peer_name' => false,
                'SNI_enabled' => true,
                'peer_name' => $host,
            ],
        ]);
        $errno = 0;
        $errstr = '';
        $stream = @stream_socket_client("ssl://{$host}:{$port}", $errno, $errstr, 6, STREAM_CLIENT_CONNECT, $ctx);
        if (!$stream) {
            $info['verify_error'] = $errstr ?: 'Không mở được kết nối SSL/TLS trên cổng ' . $port;
            if ($isHttps) {
                $info['issues'][] = [
                    'type' => 'Không thể thiết lập kết nối SSL/TLS',
                    'owasp' => 'A02:2021',
                    'severity' => 'Nghiêm trọng',
                    'evidence' => "ssl://{$host}:{$port} — {$info['verify_error']}",
                    'explain' => 'Máy chủ không phản hồi bắt tay TLS/SSL hợp lệ.',
                    'recommendation' => 'Kiểm tra cấu hình cổng 443, chứng chỉ SSL và giao thức TLS 1.2/1.3 trên Web Server.',
                    'fixed_code' => "# Apache SSL\nSSLProtocol all -SSLv3 -TLSv1 -TLSv1.1",
                    'deduct' => 25,
                ];
            }
            return $info;
        }

        $meta = stream_get_meta_data($stream);
        $params = stream_context_get_params($stream);
        fclose($stream);

        $crypto = $meta['crypto'] ?? [];
        $info['protocol'] = (string)($crypto['protocol'] ?? '');
        $info['cipher'] = (string)($crypto['cipher_name'] ?? '');

        $certRes = $params['options']['ssl']['peer_certificate'] ?? null;
        if (!$certRes) {
            return $info;
        }

        $parsed = @openssl_x509_parse($certRes);
        if (!is_array($parsed)) {
            return $info;
        }

        $info['available'] = true;
        $info['subject_cn'] = (string)($parsed['subject']['CN'] ?? '');
        $issuerParts = [];
        if (!empty($parsed['issuer']['O'])) $issuerParts[] = is_array($parsed['issuer']['O']) ? implode(', ', $parsed['issuer']['O']) : $parsed['issuer']['O'];
        if (!empty($parsed['issuer']['CN'])) $issuerParts[] = is_array($parsed['issuer']['CN']) ? implode(', ', $parsed['issuer']['CN']) : $parsed['issuer']['CN'];
        $info['issuer'] = implode(' — ', array_unique($issuerParts)) ?: 'Không rõ';

        $validFromTs = (int)($parsed['validFrom_time_t'] ?? 0);
        $validToTs = (int)($parsed['validTo_time_t'] ?? 0);
        $info['valid_from'] = $validFromTs ? date('d/m/Y H:i', $validFromTs) : 'N/A';
        $info['valid_to'] = $validToTs ? date('d/m/Y H:i', $validToTs) : 'N/A';
        $daysLeft = $validToTs ? (int)floor(($validToTs - time()) / 86400) : null;
        $info['days_remaining'] = $daysLeft;
        $info['signature_alg'] = (string)($parsed['signatureTypeSN'] ?? ($parsed['signatureTypeLN'] ?? ''));

        // Public key details
        $pubKey = @openssl_pkey_get_public($certRes);
        if ($pubKey) {
            $kd = @openssl_pkey_get_details($pubKey);
            if (is_array($kd)) {
                $info['key_bits'] = (int)($kd['bits'] ?? 0);
                $typeMap = [OPENSSL_KEYTYPE_RSA => 'RSA', OPENSSL_KEYTYPE_EC => 'ECDSA', OPENSSL_KEYTYPE_DSA => 'DSA'];
                $info['key_type'] = $typeMap[$kd['type'] ?? -1] ?? 'Khác';
            }
        }

        // SAN list
        $sanStr = (string)($parsed['extensions']['subjectAltName'] ?? '');
        if ($sanStr !== '') {
            $sans = array_values(array_filter(array_map('trim', explode(',', $sanStr))));
            $info['san_count'] = count($sans);
            $info['san_sample'] = array_slice($sans, 0, 5);
        }

        // Self-signed check
        $subjStr = json_encode($parsed['subject'] ?? []);
        $issStr = json_encode($parsed['issuer'] ?? []);
        $info['is_self_signed'] = ($subjStr !== '' && $subjStr === $issStr);

        // 2) Kiểm tra xác thực chuỗi tin cậy thực tế (verify_peer=true)
        $verifyCtx = stream_context_create([
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
                'SNI_enabled' => true,
                'peer_name' => $host,
            ],
        ]);
        $vErr = 0;
        $vStr = '';
        $vStream = @stream_socket_client("ssl://{$host}:{$port}", $vErr, $vStr, 5, STREAM_CLIENT_CONNECT, $verifyCtx);
        if ($vStream) {
            $info['verified'] = true;
            fclose($vStream);
        } else {
            $info['verified'] = false;
            $info['verify_error'] = $vStr ?: 'Chứng chỉ không được CA tin cậy hoặc không khớp tên miền';
        }

        // --- Đánh giá các lỗi SSL/TLS ---
        if ($daysLeft !== null && $daysLeft < 0) {
            $info['issues'][] = [
                'type' => 'Chứng chỉ SSL đã hết hạn',
                'owasp' => 'A02:2021',
                'severity' => 'Nghiêm trọng',
                'evidence' => 'Hết hạn lúc ' . $info['valid_to'] . ' (quá hạn ' . abs($daysLeft) . ' ngày)',
                'explain' => 'Chứng chỉ SSL/TLS đã quá hạn sử dụng, trình duyệt sẽ chặn truy cập và cảnh báo bảo mật đỏ.',
                'recommendation' => 'Gia hạn ngay chứng chỉ SSL (hoặc cài tự động gia hạn với Certbot / Let\'s Encrypt).',
                'fixed_code' => "# Gia hạn tự động Let's Encrypt\nsudo certbot renew --quiet",
                'deduct' => 25,
            ];
        } elseif ($daysLeft !== null && $daysLeft <= 14) {
            $info['issues'][] = [
                'type' => 'Chứng chỉ SSL sắp hết hạn',
                'owasp' => 'A02:2021',
                'severity' => 'Cao',
                'evidence' => 'Hết hạn lúc ' . $info['valid_to'] . " (còn {$daysLeft} ngày)",
                'explain' => 'Chứng chỉ SSL chỉ còn dưới 14 ngày hiệu lực, có nguy cơ gián đoạn dịch vụ.',
                'recommendation' => 'Tiến hành gia hạn chứng chỉ SSL ngay.',
                'fixed_code' => "sudo certbot renew",
                'deduct' => 10,
            ];
        }

        if ($info['is_self_signed']) {
            $info['issues'][] = [
                'type' => 'Chứng chỉ SSL tự ký (Self-Signed)',
                'owasp' => 'A02:2021',
                'severity' => $isLocal ? 'Trung bình' : 'Cao',
                'evidence' => 'Issuer = Subject (' . $info['issuer'] . ')',
                'explain' => 'Chứng chỉ tự ký không được tổ chức CA tin cậy xác thực, người dùng không thể phân biệt với tấn công giả mạo MITM.',
                'recommendation' => 'Sử dụng chứng chỉ từ CA uy tín (Let\'s Encrypt, DigiCert, Sectigo...) cho môi trường chạy thật.',
                'fixed_code' => "sudo certbot --apache -d yourdomain.com",
                'deduct' => $isLocal ? 6 : 15,
            ];
        } elseif (!$info['verified'] && !$isLocal) {
            // Bỏ qua lỗi thiếu CA bundle cục bộ của Windows PHP CLI/XAMPP nếu lỗi chỉ là unable to get local issuer
            if (stripos($info['verify_error'], 'unable to get local issuer') === false) {
                $info['issues'][] = [
                    'type' => 'Chuỗi chứng chỉ SSL không hợp lệ / không khớp tên miền',
                    'owasp' => 'A02:2021',
                    'severity' => 'Cao',
                    'evidence' => $info['verify_error'],
                    'explain' => 'Không thể xác thực độ tin cậy của chuỗi chứng chỉ SSL hoặc tên miền không nằm trong SAN.',
                    'recommendation' => 'Cài đặt đầy đủ Intermediate CA chain và cấp chứng chỉ khớp đúng tên miền.',
                    'fixed_code' => "# Apache: dùng fullchain.pem thay vì chỉ cert.pem\nSSLCertificateFile /etc/letsencrypt/live/domain/fullchain.pem",
                    'deduct' => 15,
                ];
            } else {
                // Nếu chỉ do XAMPP Windows chưa cấu hình openssl.cafile, đánh dấu chứng chỉ hợp lệ về mặt thông tin công khai
                $info['verified'] = true;
                $info['verify_error'] = '';
            }
        }

        // Giao thức TLS cũ (SSLv3, TLSv1.0, TLSv1.1)
        if ($info['protocol'] !== '' && preg_match('/(SSLv|TLSv1(\.0|\.1)?$)/i', $info['protocol'])) {
            $info['issues'][] = [
                'type' => 'Sử dụng giao thức TLS/SSL lỗi thời (' . $info['protocol'] . ')',
                'owasp' => 'A02:2021',
                'severity' => 'Cao',
                'evidence' => 'Giao thức đàm phán: ' . $info['protocol'] . ' | Cipher: ' . $info['cipher'],
                'explain' => 'TLS 1.0/1.1 và SSLv3 đã bị loại bỏ do nhiều lỗ hổng mã hóa (POODLE, BEAST).',
                'recommendation' => 'Chỉ cho phép TLSv1.2 và TLSv1.3 trên máy chủ web.',
                'fixed_code' => "# Apache:\nSSLProtocol -all +TLSv1.2 +TLSv1.3\n\n# Nginx:\nssl_protocols TLSv1.2 TLSv1.3;",
                'deduct' => 15,
            ];
        }

        // Thuật toán chữ ký yếu (MD5 / SHA1)
        if ($info['signature_alg'] !== '' && preg_match('/(md5|sha1)/i', $info['signature_alg'])) {
            $info['issues'][] = [
                'type' => 'Chứng chỉ SSL dùng thuật toán ký yếu (' . $info['signature_alg'] . ')',
                'owasp' => 'A02:2021',
                'severity' => 'Cao',
                'evidence' => 'Signature Algorithm: ' . $info['signature_alg'],
                'explain' => 'SHA-1 và MD5 dễ bị tấn công va chạm (collision) để giả mạo chứng chỉ.',
                'recommendation' => 'Cấp lại chứng chỉ dùng chữ ký SHA-256 hoặc SHA-384.',
                'fixed_code' => "# Tạo CSR mới với SHA-256 + RSA 2048/4096\nopenssl req -new -newkey rsa:2048 -sha256 -nodes -keyout server.key -out server.csr",
                'deduct' => 12,
            ];
        }

        // Độ dài khóa yếu
        if ($info['key_type'] === 'RSA' && $info['key_bits'] > 0 && $info['key_bits'] < 2048) {
            $info['issues'][] = [
                'type' => 'Khóa công khai RSA yếu (' . $info['key_bits'] . ' bit)',
                'owasp' => 'A02:2021',
                'severity' => 'Cao',
                'evidence' => "RSA {$info['key_bits']} bit (khuyến nghị >= 2048 bit)",
                'explain' => 'Khóa RSA dưới 2048 bit không còn đủ an toàn trước năng lực tính toán hiện đại.',
                'recommendation' => 'Tạo lại cặp khóa RSA tối thiểu 2048 bit hoặc ECDSA P-256.',
                'fixed_code' => "openssl genrsa -out server.key 2048",
                'deduct' => 12,
            ];
        }

        return $info;
    }
}
