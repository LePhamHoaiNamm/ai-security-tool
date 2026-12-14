<?php
/**
 * test_scenarios/run_eval.php
 * Script đánh giá tự động bộ 15 kịch bản kiểm thử đa ngôn ngữ của AI Security Tool:
 *   - Phase A: Đánh giá Lớp 1 (Static / Taint) trên 11 file lỗi + 4 file bẫy an toàn.
 *   - Phase B (tùy chọn --ai): Đánh giá Lớp 2 (Groq AI) — giải thích tiếng Việt, đánh giá severity, sinh mã vá.
 *   - Phase C: Kiểm chứng 11 file đã vá (fixed/) — đo Tỷ lệ khắc phục lỗi thành công (Fix Success Rate %)
 *              và kiểm tra cú pháp / biên dịch thực tế (php -l, python py_compile, node --check, javac).
 *
 * Cách chạy:
 *   d:\xampp\xampp\php\php.exe test_scenarios/run_eval.php
 *   d:\xampp\xampp\php\php.exe test_scenarios/run_eval.php --ai
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('CLI only');
}

define('CONFIG_NO_DB', true);
require_once dirname(__DIR__) . '/analyzer.php';

$useAi = in_array('--ai', $argv, true);
$baseDir = __DIR__;
$gtPath = $baseDir . '/ground_truth.json';
$gt = json_decode((string)file_get_contents($gtPath), true);
if (!is_array($gt) || empty($gt['scenarios'])) {
    fwrite(STDERR, "Không đọc được ground_truth.json\n");
    exit(1);
}

function normSev(string $s): string {
    $l = mb_strtolower(trim($s), 'UTF-8');
    if (strpos($l, 'critical') !== false || strpos($l, 'nghiêm trọng') !== false) return 'Critical';
    if (strpos($l, 'high') !== false || strpos($l, 'cao') !== false) return 'High';
    if (strpos($l, 'medium') !== false || strpos($l, 'trung bình') !== false) return 'Medium';
    return 'Low';
}

function countBySev(array $findings): array {
    $c = ['Critical' => 0, 'High' => 0, 'Medium' => 0, 'Low' => 0];
    foreach ($findings as $f) {
        $k = normSev((string)($f['severity'] ?? 'Medium'));
        $c[$k]++;
    }
    return $c;
}

function checkSyntax(string $filePath): array {
    $ext = strtolower(pathinfo($filePath, PATHINFO_EXTENSION));
    $escaped = escapeshellarg($filePath);
    if ($ext === 'php') {
        $php = PHP_BINARY;
        $cmd = escapeshellarg($php) . ' -l ' . $escaped . ' 2>&1';
        exec($cmd, $out, $code);
        return ['tool' => 'php -l', 'checked' => true, 'ok' => ($code === 0), 'msg' => trim(implode(' ', $out))];
    }
    if ($ext === 'py') {
        $cmd = 'python -m py_compile ' . $escaped . ' 2>&1';
        exec($cmd, $out, $code);
        return ['tool' => 'py_compile', 'checked' => true, 'ok' => ($code === 0), 'msg' => $code === 0 ? 'OK' : trim(implode(' ', $out))];
    }
    if ($ext === 'js') {
        $cmd = 'node --check ' . $escaped . ' 2>&1';
        exec($cmd, $out, $code);
        return ['tool' => 'node --check', 'checked' => true, 'ok' => ($code === 0), 'msg' => $code === 0 ? 'OK' : trim(implode(' ', $out))];
    }
    if ($ext === 'java') {
        $tmpOut = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'java_chk_' . uniqid();
        @mkdir($tmpOut, 0700, true);
        $cmd = 'javac -d ' . escapeshellarg($tmpOut) . ' ' . $escaped . ' 2>&1';
        exec($cmd, $out, $code);
        sastRemoveDir($tmpOut);
        return ['tool' => 'javac', 'checked' => true, 'ok' => ($code === 0), 'msg' => $code === 0 ? 'OK' : trim(implode(' ', $out))];
    }
    return ['tool' => 'N/A', 'checked' => false, 'ok' => true, 'msg' => 'Không cần trình biên dịch'];
}

echo "===========================================================================\n";
echo "  AI SECURITY TOOL — DANH GIA BO 15 KICH BAN DA NGON NGU (L1" . ($useAi ? " + L2 AI" : "") . ")\n";
echo "===========================================================================\n\n";

$results = [
    'generated_at' => date('c'),
    'ai_enabled' => $useAi,
    'scenarios' => [],
    'summary' => [],
];

$fileTP = 0; $fileFP = 0; $fileTN = 0; $fileFN = 0;
$totalExpectedVulns = 0;
$totalDetectedVulnsL1 = 0;
$totalSafeFPL1 = 0;
$sevTotalsL1 = ['Critical' => 0, 'High' => 0, 'Medium' => 0, 'Low' => 0];
$sevExpected = ['Critical' => 0, 'High' => 0, 'Medium' => 0, 'Low' => 0];
$totalTimeMsL1 = 0.0;

// Fix evaluation counters
$totalFixedFiles = 0;
$fixedCleanFilesL1 = 0;
$fixedResidualVulnsL1 = 0;
$syntaxChecked = 0;
$syntaxPassed = 0;

// AI evaluation counters
$aiCalls = 0;
$aiSuccess = 0;
$aiTotalVulns = 0;
$aiWithVietnameseExplain = 0;
$aiWithFixedCode = 0;
$aiTotalTimeMs = 0.0;
$aiFixedResidualConfirmed = 0;

foreach ($gt['scenarios'] as $sc) {
    $id = $sc['id'];
    $file = $sc['file'];
    $group = $sc['group'];
    $isVuln = (bool)$sc['is_vulnerable'];
    $expected = $sc['expected_vulns'];
    $srcPath = $baseDir . '/' . $group . '/' . $file;
    $code = (string)file_get_contents($srcPath);

    $t0 = microtime(true);
    $l1 = sastAnalyzeFile($code, $file);
    $dtMs = round((microtime(true) - $t0) * 1000, 2);
    $totalTimeMsL1 += $dtMs;

    $detectedFlag = count($l1) > 0;
    if ($isVuln && $detectedFlag) $fileTP++;
    elseif (!$isVuln && $detectedFlag) $fileFP++;
    elseif (!$isVuln && !$detectedFlag) $fileTN++;
    else $fileFN++;

    $expCount = count($expected);
    $l1Count = count($l1);
    $l1Sev = countBySev($l1);
    if ($isVuln) {
        $totalExpectedVulns += $expCount;
        $totalDetectedVulnsL1 += $l1Count;
        foreach ($l1Sev as $k => $v) $sevTotalsL1[$k] += $v;
        foreach ($expected as $ev) $sevExpected[normSev($ev['severity'])]++;
    } else {
        $totalSafeFPL1 += $l1Count;
    }

    $entry = [
        'id' => $id,
        'file' => $file,
        'group' => $group,
        'language' => $sc['language'],
        'is_vulnerable' => $isVuln,
        'expected_count' => $expCount,
        'l1_count' => $l1Count,
        'l1_severity' => $l1Sev,
        'l1_time_ms' => $dtMs,
        'l1_findings' => array_map(fn($f) => [
            'line' => $f['line'],
            'type' => $f['type'],
            'owasp' => $f['owasp'],
            'severity' => normSev((string)$f['severity']),
        ], $l1),
    ];

    // Layer 2 AI evaluation on vulnerable files
    if ($useAi && $isVuln && $l1Count > 0) {
        $aiCalls++;
        $tAi = microtime(true);
        $aiRes = callGroqAI($code, $l1, $file);
        $aiMs = round((microtime(true) - $tAi) * 1000, 1);
        $aiTotalTimeMs += $aiMs;

        if (!isset($aiRes['error'])) {
            $aiSuccess++;
            $aiVulns = is_array($aiRes['vulnerabilities'] ?? null) ? $aiRes['vulnerabilities'] : [];
            $aiTotalVulns += count($aiVulns);
            $hasFix = 0; $hasVi = 0;
            foreach ($aiVulns as $av) {
                if (trim((string)($av['fixed_code'] ?? '')) !== '') { $hasFix++; $aiWithFixedCode++; }
                if (mb_strlen(trim((string)($av['explain'] ?? '')), 'UTF-8') >= 15) { $hasVi++; $aiWithVietnameseExplain++; }
            }
            $entry['ai_l2'] = [
                'ok' => true,
                'time_ms' => $aiMs,
                'count' => count($aiVulns),
                'severity' => countBySev($aiVulns),
                'with_fixed_code' => $hasFix,
                'with_explain' => $hasVi,
                'findings' => array_map(fn($v) => [
                    'line' => $v['line'] ?? 'N/A',
                    'type' => $v['type'] ?? '',
                    'owasp' => $v['owasp'] ?? 'N/A',
                    'severity' => normSev((string)($v['severity'] ?? 'Medium')),
                    'has_fix' => trim((string)($v['fixed_code'] ?? '')) !== '',
                ], $aiVulns),
            ];
        } else {
            $entry['ai_l2'] = ['ok' => false, 'time_ms' => $aiMs, 'error' => $aiRes['error']];
        }
        usleep(350000); // 350ms giãn cách tránh chạm RPM Groq
    }

    // Fixed counterpart evaluation
    if ($isVuln) {
        $fixedPath = $baseDir . '/fixed/' . $file;
        if (is_readable($fixedPath)) {
            $totalFixedFiles++;
            $fixedCode = (string)file_get_contents($fixedPath);
            $fixedL1 = sastAnalyzeFile($fixedCode, $file);
            $fixedL1Count = count($fixedL1);
            $fixedResidualVulnsL1 += $fixedL1Count;
            if ($fixedL1Count === 0) $fixedCleanFilesL1++;

            $syn = checkSyntax($fixedPath);
            if ($syn['checked']) {
                $syntaxChecked++;
                if ($syn['ok']) $syntaxPassed++;
            }

            $fixedEntry = [
                'l1_residual_count' => $fixedL1Count,
                'l1_residual_findings' => array_map(fn($f) => [
                    'line' => $f['line'],
                    'type' => $f['type'],
                    'severity' => normSev((string)$f['severity']),
                ], $fixedL1),
                'syntax' => $syn,
            ];

            // Nếu Lớp 1 còn cảnh báo tĩnh ở file đã vá (ví dụ đa dòng XXE), kiểm tra xem AI Lớp 2 có nhận ra đã vá không
            if ($useAi && $fixedL1Count > 0) {
                // Gọi trực tiếp groqChatJson với prompt ngữ cảnh để kiểm chứng khả năng lọc FP của AI Lớp 2
                $ctxPrompt = "Bạn là chuyên gia AppSec. Kiểm tra xem đoạn mã sau đã vá lỗ hổng an toàn chưa. "
                    . "Chỉ trả về JSON: {\"is_still_vulnerable\": true|false, \"reason\": \"(tiếng Việt ngắn gọn)\"}.\n"
                    . "File: {$file}\n```\n{$fixedCode}\n```";
                $chk = groqChatJson($ctxPrompt, 512);
                if (!isset($chk['error']) && is_array($chk['data'])) {
                    $still = filter_var($chk['data']['is_still_vulnerable'] ?? true, FILTER_VALIDATE_BOOLEAN);
                    if ($still) $aiFixedResidualConfirmed += $fixedL1Count;
                    $fixedEntry['ai_l2_verification'] = [
                        'ok' => true,
                        'is_still_vulnerable' => $still,
                        'reason' => (string)($chk['data']['reason'] ?? ''),
                    ];
                } else {
                    $aiFixedResidualConfirmed += $fixedL1Count;
                    $fixedEntry['ai_l2_verification'] = [
                        'ok' => false,
                        'error' => (string)($chk['error'] ?? 'Unknown AI error'),
                    ];
                }
            }

            $entry['fixed_eval'] = $fixedEntry;
        }
    }

    $results['scenarios'][] = $entry;

    $statusStr = $isVuln
        ? sprintf("L1=%d/%d (C:%d H:%d M:%d L:%d) | Fixed L1=%d | Syn=%s",
            $l1Count, $expCount, $l1Sev['Critical'], $l1Sev['High'], $l1Sev['Medium'], $l1Sev['Low'],
            $entry['fixed_eval']['l1_residual_count'] ?? -1,
            ($entry['fixed_eval']['syntax']['checked'] ?? false)
                ? (($entry['fixed_eval']['syntax']['ok'] ?? false) ? 'OK' : 'FAIL')
                : 'N/A')
        : sprintf("SAFE TRAP -> L1=%d FP (%s)", $l1Count, $l1Count === 0 ? 'PASS' : 'FAIL');

    echo sprintf("[%s] %-34s %-12s %s\n", $id, $file, $sc['language'], $statusStr);
}

$precisionFile = ($fileTP + $fileFP) > 0 ? round($fileTP / ($fileTP + $fileFP) * 100, 2) : 0;
$recallFile = ($fileTP + $fileFN) > 0 ? round($fileTP / ($fileTP + $fileFN) * 100, 2) : 0;
$f1File = ($precisionFile + $recallFile) > 0 ? round(2 * $precisionFile * $recallFile / ($precisionFile + $recallFile), 2) : 0;
$fixRateL1 = $totalDetectedVulnsL1 > 0 ? round(($totalDetectedVulnsL1 - $fixedResidualVulnsL1) / $totalDetectedVulnsL1 * 100, 2) : 0;
$fixRateWithAiVerify = ($useAi && $totalDetectedVulnsL1 > 0)
    ? round(($totalDetectedVulnsL1 - $aiFixedResidualConfirmed) / $totalDetectedVulnsL1 * 100, 2)
    : null;

$results['summary'] = [
    'total_scenarios' => count($gt['scenarios']),
    'vulnerable_files' => $fileTP + $fileFN,
    'safe_trap_files' => $fileTN + $fileFP,
    'file_level_metrics' => [
        'TP' => $fileTP, 'FP' => $fileFP, 'TN' => $fileTN, 'FN' => $fileFN,
        'precision_pct' => $precisionFile,
        'recall_pct' => $recallFile,
        'f1_pct' => $f1File,
    ],
    'vuln_level_l1' => [
        'expected_total' => $totalExpectedVulns,
        'detected_total' => $totalDetectedVulnsL1,
        'safe_fp_total' => $totalSafeFPL1,
        'expected_severity' => $sevExpected,
        'detected_severity' => $sevTotalsL1,
        'total_time_ms' => round($totalTimeMsL1, 2),
    ],
    'fix_verification' => [
        'total_fixed_files' => $totalFixedFiles,
        'clean_files_l1' => $fixedCleanFilesL1,
        'vulns_before_l1' => $totalDetectedVulnsL1,
        'residual_vulns_l1' => $fixedResidualVulnsL1,
        'fix_success_rate_l1_pct' => $fixRateL1,
        'residual_vulns_after_ai_verify' => $useAi ? $aiFixedResidualConfirmed : null,
        'fix_success_rate_ai_verified_pct' => $fixRateWithAiVerify,
        'syntax_checked' => $syntaxChecked,
        'syntax_passed' => $syntaxPassed,
        'syntax_pass_rate_pct' => $syntaxChecked > 0 ? round($syntaxPassed / $syntaxChecked * 100, 2) : 100,
    ],
    'ai_l2_summary' => $useAi ? [
        'calls' => $aiCalls,
        'success' => $aiSuccess,
        'total_vulns' => $aiTotalVulns,
        'with_explain' => $aiWithVietnameseExplain,
        'with_fixed_code' => $aiWithFixedCode,
        'explain_rate_pct' => $aiTotalVulns > 0 ? round($aiWithVietnameseExplain / $aiTotalVulns * 100, 2) : 0,
        'fixed_code_rate_pct' => $aiTotalVulns > 0 ? round($aiWithFixedCode / $aiTotalVulns * 100, 2) : 0,
        'total_time_ms' => round($aiTotalTimeMs, 1),
    ] : null,
];

file_put_contents($baseDir . '/eval_results.json', json_encode($results, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));

echo "\n---------------------------------------------------------------------------\n";
echo sprintf("FILE-LEVEL  : TP=%d FP=%d TN=%d FN=%d | Precision=%.2f%% Recall=%.2f%% F1=%.2f%%\n",
    $fileTP, $fileFP, $fileTN, $fileFN, $precisionFile, $recallFile, $f1File);
echo sprintf("VULN-LEVEL  : Expected=%d | L1 Detected=%d | Safe Trap FP=%d | L1 Time=%.2f ms\n",
    $totalExpectedVulns, $totalDetectedVulnsL1, $totalSafeFPL1, $totalTimeMsL1);
echo sprintf("SEVERITY L1 : Critical=%d | High=%d | Medium=%d | Low=%d\n",
    $sevTotalsL1['Critical'], $sevTotalsL1['High'], $sevTotalsL1['Medium'], $sevTotalsL1['Low']);
echo sprintf("FIX VERIFY  : L1 Clean Files=%d/%d | Vulns %d -> %d | Fix Success Rate (L1)=%.2f%%\n",
    $fixedCleanFilesL1, $totalFixedFiles, $totalDetectedVulnsL1, $fixedResidualVulnsL1, $fixRateL1);
if ($useAi) {
    echo sprintf("AI L2 VERIFY: Calls=%d/%d | Vulns=%d | Explain=%.1f%% | FixedCode=%.1f%% | AI-Verified Fix Rate=%.2f%%\n",
        $aiSuccess, $aiCalls, $aiTotalVulns,
        $results['summary']['ai_l2_summary']['explain_rate_pct'],
        $results['summary']['ai_l2_summary']['fixed_code_rate_pct'],
        $fixRateWithAiVerify ?? 0);
}
echo sprintf("SYNTAX CHECK: %d/%d passed (%.2f%%)\n",
    $syntaxPassed, $syntaxChecked, $results['summary']['fix_verification']['syntax_pass_rate_pct']);
echo "Saved: test_scenarios/eval_results.json\n";
