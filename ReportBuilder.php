<?php
// lib/ReportBuilder.php
// Normalizes scan_history records (SAST / DAST / Combined) and builds PDF, DOCX, and HTML reports.

require_once __DIR__ . '/SimplePdfWriter.php';
require_once __DIR__ . '/SimpleDocxWriter.php';

class ReportBuilder {
    public static function normalizeSeverity(string $raw): array {
        $s = mb_strtolower(trim($raw), 'UTF-8');
        if (strpos($s, 'critical') !== false || strpos($s, 'nghiêm trọng') !== false) {
            return ['key' => 'critical', 'label' => 'Nghiêm trọng', 'rgb' => [220, 38, 38], 'hex' => 'DC2626', 'bgHex' => 'FEE2E2'];
        }
        if (strpos($s, 'high') !== false || strpos($s, 'cao') !== false) {
            return ['key' => 'high', 'label' => 'Cao', 'rgb' => [234, 88, 12], 'hex' => 'EA580C', 'bgHex' => 'FFEDD5'];
        }
        if (strpos($s, 'medium') !== false || strpos($s, 'trung bình') !== false) {
            return ['key' => 'medium', 'label' => 'Trung bình', 'rgb' => [202, 138, 4], 'hex' => 'CA8A04', 'bgHex' => 'FEF9C3'];
        }
        return ['key' => 'low', 'label' => 'Thấp', 'rgb' => [37, 99, 235], 'hex' => '2563EB', 'bgHex' => 'DBEAFE'];
    }

    /**
     * Build a structured report model from one or more scan_history rows.
     */
    public static function buildModel(array $rows, string $title = '', string $generatedBy = 'Admin'): array {
        date_default_timezone_set('Asia/Ho_Chi_Minh');
        $isMulti = count($rows) > 1;
        $first = $rows[0] ?? null;

        if ($title === '') {
            if ($isMulti) {
                $title = 'BÁO CÁO TỔNG HỢP ĐÁNH GIÁ BẢO MẬT HỆ THỐNG';
            } elseif ($first) {
                if ($first['scan_type'] === 'SAST') {
                    $title = 'BÁO CÁO PHÂN TÍCH MÃ NGUỒN TĨNH (SAST)';
                } elseif ($first['scan_type'] === 'HEADERS_SSL') {
                    $title = 'BÁO CÁO KIỂM TRA HTTP SECURITY HEADERS & SSL/TLS';
                } else {
                    $title = 'BÁO CÁO KIỂM THỬ XÂM NHẬP ĐỘNG (DAST)';
                }
            } else {
                $title = 'BÁO CÁO ĐÁNH GIÁ BẢO MẬT';
            }
        }

        $findings = [];
        $sevCounts = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0];
        $totalFilesScanned = 0;
        $languages = [];
        $scansMeta = [];
        $headerSslMeta = null;

        foreach ($rows as $row) {
            $scanType = strtoupper((string)($row['scan_type'] ?? 'SAST'));
            $target = (string)($row['target'] ?? '');
            $scanDate = (string)($row['scan_date'] ?? date('Y-m-d H:i:s'));
            $data = json_decode((string)($row['details'] ?? ''), true);
            $scanVulnCount = 0;

            if ($scanType === 'SAST' && is_array($data)) {
                $filesScanned = (int)($data['files_scanned'] ?? 1);
                $totalFilesScanned += $filesScanned;
                if (!empty($data['languages']) && is_array($data['languages'])) {
                    foreach ($data['languages'] as $lang => $cnt) {
                        $languages[$lang] = ($languages[$lang] ?? 0) + (int)$cnt;
                    }
                }
                foreach ((array)($data['vulnerabilities'] ?? []) as $v) {
                    if (!is_array($v)) continue;
                    $sev = self::normalizeSeverity((string)($v['severity'] ?? 'High'));
                    $sevCounts[$sev['key']]++;
                    $scanVulnCount++;
                    $findings[] = [
                        'scan_id' => $row['id'] ?? '',
                        'scan_type' => 'SAST',
                        'target' => $target,
                        'file' => (string)($v['file'] ?? $target),
                        'language' => (string)($v['language'] ?? ''),
                        'line' => (string)($v['line'] ?? 'N/A'),
                        'type' => (string)($v['type'] ?? 'Lỗ hổng bảo mật'),
                        'owasp' => (string)($v['owasp'] ?? 'N/A'),
                        'severity' => $sev,
                        'code' => (string)($v['code'] ?? ''),
                        'explain' => (string)($v['explain'] ?? ($v['reason'] ?? '')),
                        'recommendation' => (string)($v['recommendation'] ?? ''),
                        'fixed_code' => (string)($v['fixed_code'] ?? ''),
                        'source' => (string)($v['source'] ?? ''),
                        'date' => $scanDate,
                    ];
                }
            } elseif ($scanType === 'DAST' && is_array($data)) {
                $items = isset($data['results']) && is_array($data['results']) ? $data['results'] : $data;
                foreach ($items as $item) {
                    if (!is_array($item)) continue;
                    $res = $item['result'] ?? [];
                    $isVuln = filter_var($res['is_vulnerable'] ?? false, FILTER_VALIDATE_BOOLEAN);
                    if (!$isVuln) continue;
                    $sev = self::normalizeSeverity((string)($res['severity'] ?? 'High'));
                    $sevCounts[$sev['key']]++;
                    $scanVulnCount++;
                    $findings[] = [
                        'scan_id' => $row['id'] ?? '',
                        'scan_type' => 'DAST',
                        'target' => $target,
                        'file' => $target,
                        'language' => 'HTTP / Web',
                        'line' => !empty($item['payload']) ? ('Payload: ' . $item['payload']) : 'URL',
                        'type' => (string)($res['detected_type'] ?? ($item['type'] ?? 'Lỗ hổng Web')),
                        'owasp' => (string)($res['owasp'] ?? 'A03:2021'),
                        'severity' => $sev,
                        'code' => (string)($res['evidence'] ?? ($item['payload'] ?? '')),
                        'explain' => (string)($res['reason'] ?? ''),
                        'recommendation' => (string)($res['recommendation'] ?? ''),
                        'fixed_code' => (string)($res['fixed_code'] ?? ''),
                        'source' => (string)($res['source'] ?? ''),
                        'date' => $scanDate,
                    ];
                }
            } elseif ($scanType === 'HEADERS_SSL' && is_array($data)) {
                if (!$isMulti) {
                    $headerSslMeta = [
                        'score' => (int)($data['score'] ?? 0),
                        'grade' => (string)($data['grade'] ?? 'N/A'),
                        'http_code' => (int)($data['http_code'] ?? 0),
                        'ssl' => is_array($data['ssl'] ?? null) ? $data['ssl'] : [],
                        'header_checks' => is_array($data['header_checks'] ?? null) ? $data['header_checks'] : [],
                    ];
                }
                foreach ((array)($data['vulnerabilities'] ?? []) as $v) {
                    if (!is_array($v)) continue;
                    $sev = self::normalizeSeverity((string)($v['severity'] ?? 'Trung bình'));
                    $sevCounts[$sev['key']]++;
                    $scanVulnCount++;
                    $findings[] = [
                        'scan_id' => $row['id'] ?? '',
                        'scan_type' => 'HEADERS_SSL',
                        'target' => $target,
                        'file' => $target,
                        'language' => 'HTTP / TLS',
                        'line' => 'Header / SSL',
                        'type' => (string)($v['type'] ?? 'Cấu hình HTTP/SSL'),
                        'owasp' => (string)($v['owasp'] ?? 'A05:2021'),
                        'severity' => $sev,
                        'code' => (string)($v['code'] ?? ''),
                        'explain' => (string)($v['explain'] ?? ''),
                        'recommendation' => (string)($v['recommendation'] ?? ''),
                        'fixed_code' => (string)($v['fixed_code'] ?? ''),
                        'source' => 'header-ssl-scanner',
                        'date' => $scanDate,
                    ];
                }
            }

            $scansMeta[] = [
                'id' => $row['id'] ?? '',
                'scan_type' => $scanType,
                'target' => $target,
                'vuln_count' => $scanVulnCount,
                'scan_date' => $scanDate,
            ];
        }

        // Overall risk rating
        $risk = 'AN TOÀN';
        $riskColor = [22, 163, 74];
        $riskHex = '16A34A';
        if ($sevCounts['critical'] > 0) {
            $risk = 'NGHIÊM TRỌNG';
            $riskColor = [220, 38, 38];
            $riskHex = 'DC2626';
        } elseif ($sevCounts['high'] > 0) {
            $risk = 'RỦI RO CAO';
            $riskColor = [234, 88, 12];
            $riskHex = 'EA580C';
        } elseif ($sevCounts['medium'] > 0) {
            $risk = 'TRUNG BÌNH';
            $riskColor = [202, 138, 4];
            $riskHex = 'CA8A04';
        } elseif ($sevCounts['low'] > 0) {
            $risk = 'THẤP';
            $riskColor = [37, 99, 235];
            $riskHex = '2563EB';
        }

        return [
            'title' => $title,
            'is_multi' => $isMulti,
            'generated_at' => date('d/m/Y H:i:s'),
            'generated_by' => $generatedBy,
            'target_summary' => $isMulti
                ? ('Tổng hợp ' . count($rows) . ' lượt quét bảo mật')
                : ($first ? (string)$first['target'] : 'N/A'),
            'scan_type_summary' => $isMulti
                ? 'Tổng hợp (SAST, DAST & Headers/SSL)'
                : ($first ? ($first['scan_type'] === 'HEADERS_SSL' ? 'HTTP Security Headers & SSL/TLS' : (string)$first['scan_type']) : 'N/A'),
            'scan_date_summary' => $isMulti
                ? ('Đến ' . date('d/m/Y H:i'))
                : ($first ? date('d/m/Y H:i', strtotime((string)$first['scan_date'])) : date('d/m/Y H:i')),
            'total_scans' => count($rows),
            'total_files_scanned' => $totalFilesScanned,
            'languages' => $languages,
            'header_ssl_meta' => $headerSslMeta,
            'total_vulns' => count($findings),
            'sev_counts' => $sevCounts,
            'risk' => $risk,
            'risk_rgb' => $riskColor,
            'risk_hex' => $riskHex,
            'scans_meta' => $scansMeta,
            'findings' => $findings,
        ];
    }

    public static function generatePdf(array $model): string {
        $pdf = new SimplePdfWriter();
        $pdf->setFooterText('AI Security Tool — ' . $model['title'] . ' | Xuất lúc ' . $model['generated_at']);

        $pdf->addBanner(
            $model['title'],
            'Mục tiêu: ' . $model['target_summary'],
            'Loại quét: ' . $model['scan_type_summary'] . '   |   Thời gian quét: ' . $model['scan_date_summary'] . '   |   Người xuất: ' . $model['generated_by']
        );

        // KPI Row
        $pdf->addKpiRow([
            ['label' => 'ĐÁNH GIÁ CHUNG', 'value' => $model['risk'], 'accent' => $model['risk_rgb']],
            ['label' => 'TỔNG LỖ HỔNG', 'value' => (string)$model['total_vulns'], 'accent' => [220, 38, 38]],
            ['label' => 'NGHIÊM TRỌNG / CAO', 'value' => (string)($model['sev_counts']['critical'] + $model['sev_counts']['high']), 'accent' => [234, 88, 12]],
            ['label' => $model['total_files_scanned'] > 0 ? 'SỐ FILE ĐÃ QUÉT' : 'SỐ LƯỢT QUÉT', 'value' => (string)($model['total_files_scanned'] > 0 ? $model['total_files_scanned'] : $model['total_scans']), 'accent' => [37, 99, 235]],
        ]);

        // Section 1: Overview
        $pdf->addSectionHeading('1. TỔNG QUAN & PHÂN BỐ MỨC ĐỘ NGHIÊM TRỌNG');
        $metaRows = [
            ['Đối tượng phân tích', $model['target_summary']],
            ['Phương thức quét', $model['scan_type_summary']],
            ['Ngày xuất báo cáo', $model['generated_at']],
            ['Mức độ rủi ro tổng thể', ['text' => $model['risk'], 'bold' => true, 'color' => $model['risk_rgb']]],
        ];
        if (!empty($model['languages'])) {
            $langParts = [];
            foreach ($model['languages'] as $l => $c) $langParts[] = "$l ($c)";
            $metaRows[] = ['Ngôn ngữ đã phân tích', implode(', ', $langParts)];
        }
        if (!empty($model['header_ssl_meta'])) {
            $hs = $model['header_ssl_meta'];
            $metaRows[] = ['Điểm & Xếp hạng Headers/SSL', $hs['score'] . '/100 (Hạng ' . $hs['grade'] . ')'];
            if (!empty($hs['ssl']['available'])) {
                $ssl = $hs['ssl'];
                $metaRows[] = ['Chứng chỉ SSL/TLS', ($ssl['protocol'] ?: 'TLS') . ' | CA: ' . ($ssl['issuer'] ?: 'N/A') . ' | Hạn đến: ' . ($ssl['valid_to'] ?: 'N/A')];
            } else {
                $metaRows[] = ['Chứng chỉ SSL/TLS', 'Không có HTTPS / Không kết nối được SSL'];
            }
        }
        $pdf->addTable(['Thông tin', 'Chi tiết'], $metaRows, [32, 68]);

        $sevRows = [
            [['text' => 'Nghiêm trọng', 'bold' => true, 'color' => [220, 38, 38]], (string)$model['sev_counts']['critical']],
            [['text' => 'Cao', 'bold' => true, 'color' => [234, 88, 12]], (string)$model['sev_counts']['high']],
            [['text' => 'Trung bình', 'bold' => true, 'color' => [202, 138, 4]], (string)$model['sev_counts']['medium']],
            [['text' => 'Thấp', 'bold' => true, 'color' => [37, 99, 235]], (string)$model['sev_counts']['low']],
        ];
        $pdf->addTable(['Mức độ nghiêm trọng', 'Số lượng phát hiện'], $sevRows, [65, 35]);

        if ($model['is_multi']) {
            $pdf->addSectionHeading('2. DANH SÁCH CÁC LƯỢT QUÉT TRONG BÁO CÁO');
            $scanRows = [];
            foreach ($model['scans_meta'] as $idx => $sm) {
                $scanRows[] = [
                    (string)($idx + 1),
                    $sm['scan_type'],
                    $sm['target'],
                    (string)$sm['vuln_count'],
                    date('d/m/Y H:i', strtotime($sm['scan_date'])),
                ];
            }
            $pdf->addTable(['#', 'Loại', 'Mục tiêu', 'Lỗ hổng', 'Thời gian'], $scanRows, [7, 12, 48, 13, 20]);
        }

        // Findings summary table
        $secNum = $model['is_multi'] ? 3 : 2;
        $pdf->addSectionHeading($secNum . '. BẢNG TỔNG HỢP LỖ HỔNG PHÁT HIỆN');
        if (empty($model['findings'])) {
            $pdf->addParagraph('Không phát hiện lỗ hổng bảo mật nào trong phạm vi quét. Hệ thống đạt trạng thái an toàn theo các tiêu chí kiểm tra hiện tại.', ['color' => [22, 163, 74], 'bold' => true]);
        } else {
            $summaryRows = [];
            foreach ($model['findings'] as $idx => $f) {
                $loc = ($f['scan_type'] === 'SAST')
                    ? ($f['file'] . ' (Dòng ' . $f['line'] . ')')
                    : $f['target'];
                $summaryRows[] = [
                    (string)($idx + 1),
                    $f['type'],
                    $f['owasp'],
                    $loc,
                    ['text' => $f['severity']['label'], 'bold' => true, 'color' => $f['severity']['rgb']],
                ];
            }
            $pdf->addTable(['STT', 'Loại lỗ hổng', 'OWASP', 'Vị trí / File', 'Mức độ'], $summaryRows, [7, 25, 13, 40, 15]);

            // Detailed findings
            $pdf->addSectionHeading(($secNum + 1) . '. CHI TIẾT LỖ HỔNG & KHUYẾN NGHỊ KHẮC PHỤC');
            foreach ($model['findings'] as $idx => $f) {
                $num = $idx + 1;
                $meta = ($f['scan_type'] === 'SAST')
                    ? ('File: ' . $f['file'] . ' | Dòng: ' . $f['line'] . ' | OWASP: ' . $f['owasp'] . ($f['language'] !== '' ? ' | Ngôn ngữ: ' . $f['language'] : ''))
                    : ('URL: ' . $f['target'] . ' | ' . $f['line'] . ' | OWASP: ' . $f['owasp']);

                $pdf->addVulnCardHeader(
                    "#{$num}. " . $f['type'],
                    $f['severity']['label'],
                    $f['severity']['rgb'],
                    $meta
                );

                if ($f['code'] !== '') {
                    $pdf->addParagraph('Đoạn mã / Bằng chứng phát hiện:', ['bold' => true, 'size' => 9]);
                    $pdf->addParagraph($f['code'], ['mono' => true, 'size' => 8.2, 'indent' => 8, 'color' => [127, 29, 29]]);
                }
                if ($f['explain'] !== '') {
                    $pdf->addParagraph('Phân tích chi tiết: ' . $f['explain'], ['size' => 9.2]);
                }
                if ($f['recommendation'] !== '') {
                    $pdf->addParagraph('Khuyến nghị khắc phục: ' . $f['recommendation'], ['size' => 9.2, 'color' => [6, 95, 70]]);
                }
                if ($f['fixed_code'] !== '') {
                    $pdf->addCodeBox($f['fixed_code'], 'Mã nguồn gợi ý đã vá an toàn:');
                }
            }
        }

        return $pdf->build();
    }

    public static function generateDocx(array $model): string {
        $doc = new SimpleDocxWriter();
        $doc->setMetadata($model['title'], $model['generated_by']);

        // Title Banner
        $doc->addParagraph($model['title'], [
            'bold' => true, 'size' => 18, 'color' => 'FFFFFF',
            'fill' => '111827', 'borderLeft' => '3B82F6',
            'spaceBefore' => 0, 'spaceAfter' => 40,
        ]);
        $doc->addParagraph(
            'Mục tiêu: ' . $model['target_summary'] . "\n"
            . 'Phương thức: ' . $model['scan_type_summary'] . '   |   Thời gian quét: ' . $model['scan_date_summary']
            . '   |   Ngày xuất: ' . $model['generated_at'] . '   |   Người xuất: ' . $model['generated_by'],
            ['size' => 9.5, 'color' => '334155', 'fill' => 'F1F5F9', 'borderLeft' => '3B82F6', 'spaceBefore' => 0, 'spaceAfter' => 160]
        );

        // Section 1: Summary
        $doc->addHeading('1. TỔNG QUAN ĐÁNH GIÁ BẢO MẬT', 1);
        $summaryMeta = [
            [['text' => 'Đánh giá rủi ro chung', 'bold' => true], ['text' => $model['risk'], 'bold' => true, 'color' => $model['risk_hex']]],
            [['text' => 'Tổng số lỗ hổng phát hiện', 'bold' => true], ['text' => (string)$model['total_vulns'], 'bold' => true, 'color' => 'DC2626']],
            [['text' => 'Phân bố mức độ', 'bold' => true], 'Nghiêm trọng: ' . $model['sev_counts']['critical'] . ' | Cao: ' . $model['sev_counts']['high'] . ' | Trung bình: ' . $model['sev_counts']['medium'] . ' | Thấp: ' . $model['sev_counts']['low']],
            [['text' => 'Số lượt quét / Số file đã quét', 'bold' => true], $model['total_scans'] . ' lượt quét' . ($model['total_files_scanned'] > 0 ? (' / ' . $model['total_files_scanned'] . ' file mã nguồn') : '')],
        ];
        if (!empty($model['languages'])) {
            $lp = [];
            foreach ($model['languages'] as $l => $c) $lp[] = "$l ($c file)";
            $summaryMeta[] = [['text' => 'Ngôn ngữ mã nguồn đã phân tích', 'bold' => true], implode(', ', $lp)];
        }
        if (!empty($model['header_ssl_meta'])) {
            $hs = $model['header_ssl_meta'];
            $summaryMeta[] = [['text' => 'Điểm & Xếp hạng Headers/SSL', 'bold' => true], ['text' => $hs['score'] . '/100 (Hạng ' . $hs['grade'] . ')', 'bold' => true]];
            if (!empty($hs['ssl']['available'])) {
                $ssl = $hs['ssl'];
                $summaryMeta[] = [['text' => 'Chứng chỉ SSL/TLS', 'bold' => true], ($ssl['protocol'] ?: 'TLS') . ' | Nhà phát hành: ' . ($ssl['issuer'] ?: 'N/A') . ' | Hạn đến: ' . ($ssl['valid_to'] ?: 'N/A')];
            }
        }
        $doc->addTable(['Chỉ tiêu', 'Kết quả'], $summaryMeta, [35, 65]);

        if ($model['is_multi']) {
            $doc->addHeading('2. DANH SÁCH LƯỢT QUÉT ĐƯỢC TỔNG HỢP', 1);
            $scanRows = [];
            foreach ($model['scans_meta'] as $idx => $sm) {
                $scanRows[] = [
                    ['text' => (string)($idx + 1), 'align' => 'center'],
                    ['text' => $sm['scan_type'], 'bold' => true, 'align' => 'center'],
                    $sm['target'],
                    ['text' => (string)$sm['vuln_count'], 'align' => 'center', 'bold' => true, 'color' => $sm['vuln_count'] > 0 ? 'DC2626' : '16A34A'],
                    date('d/m/Y H:i', strtotime($sm['scan_date'])),
                ];
            }
            $doc->addTable(['STT', 'Loại', 'Mục tiêu', 'Lỗ hổng', 'Thời gian'], $scanRows, [8, 12, 46, 14, 20]);
        }

        $secNum = $model['is_multi'] ? 3 : 2;
        $doc->addHeading($secNum . '. BẢNG TỔNG HỢP LỖ HỔNG', 1);
        if (empty($model['findings'])) {
            $doc->addParagraph('✅ Không phát hiện lỗ hổng bảo mật nào trong phạm vi quét.', ['bold' => true, 'color' => '16A34A', 'fill' => 'ECFDF5', 'borderLeft' => '16A34A']);
        } else {
            $rows = [];
            foreach ($model['findings'] as $idx => $f) {
                $loc = ($f['scan_type'] === 'SAST')
                    ? ($f['file'] . ' (Dòng ' . $f['line'] . ')')
                    : $f['target'];
                $rows[] = [
                    ['text' => (string)($idx + 1), 'align' => 'center'],
                    ['text' => $f['type'], 'bold' => true],
                    ['text' => $f['owasp'], 'align' => 'center'],
                    $loc,
                    ['text' => $f['severity']['label'], 'bold' => true, 'color' => $f['severity']['hex'], 'fill' => $f['severity']['bgHex'], 'align' => 'center'],
                ];
            }
            $doc->addTable(['STT', 'Loại lỗ hổng', 'OWASP', 'Vị trí / File', 'Mức độ'], $rows, [7, 25, 13, 40, 15]);

            $doc->addHeading(($secNum + 1) . '. PHÂN TÍCH CHI TIẾT & MÃ VÁ AN TOÀN', 1);
            foreach ($model['findings'] as $idx => $f) {
                $num = $idx + 1;
                $doc->addParagraph(
                    "#{$num}. {$f['type']}  [{$f['severity']['label']}]  ({$f['owasp']})",
                    [
                        'bold' => true, 'size' => 11.5, 'color' => '991B1B',
                        'fill' => 'FEF2F2', 'borderLeft' => $f['severity']['hex'],
                        'spaceBefore' => 160, 'spaceAfter' => 60,
                    ]
                );
                if ($f['scan_type'] === 'SAST') {
                    $doc->addRichParagraph([
                        ['text' => 'Tệp tin: ', 'bold' => true],
                        ['text' => $f['file'] . '   |   '],
                        ['text' => 'Vị trí: ', 'bold' => true],
                        ['text' => 'Dòng ' . $f['line'] . ($f['language'] !== '' ? '   |   Ngôn ngữ: ' . $f['language'] : '')],
                    ]);
                } else {
                    $doc->addRichParagraph([
                        ['text' => 'URL mục tiêu: ', 'bold' => true],
                        ['text' => $f['target'] . '   |   '],
                        ['text' => $f['line'], 'color' => 'B91C1C'],
                    ]);
                }
                if ($f['code'] !== '') {
                    $doc->addRichParagraph([
                        ['text' => 'Đoạn mã / Bằng chứng: ', 'bold' => true],
                        ['text' => $f['code'], 'font' => 'Consolas', 'size' => 9, 'color' => '991B1B'],
                    ]);
                }
                if ($f['explain'] !== '') {
                    $doc->addRichParagraph([
                        ['text' => 'Phân tích nguyên nhân: ', 'bold' => true],
                        ['text' => $f['explain']],
                    ]);
                }
                if ($f['recommendation'] !== '') {
                    $doc->addRichParagraph([
                        ['text' => 'Khuyến nghị khắc phục: ', 'bold' => true, 'color' => '065F46'],
                        ['text' => $f['recommendation']],
                    ]);
                }
                if ($f['fixed_code'] !== '') {
                    $doc->addCodeBlock($f['fixed_code'], 'Giải pháp (Mã nguồn đã vá an toàn):');
                }
                $doc->addDivider();
            }
        }

        return $doc->build();
    }

    public static function generatePrintableHtml(array $model, string $pdfUrl = '', string $docxUrl = ''): string {
        $e = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        ob_start();
        ?>
<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<title><?= $e($model['title']) ?> — AI Security Tool</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.1/font/bootstrap-icons.css">
<style>
    body { font-family: 'Segoe UI', Inter, Arial, sans-serif; background: #f1f5f9; color: #1e293b; }
    .report-sheet { max-width: 960px; margin: 24px auto; background: #fff; border-radius: 12px; box-shadow: 0 8px 30px rgba(0,0,0,.08); overflow: hidden; }
    .report-banner { background: #111827; color: #fff; padding: 28px 36px; border-left: 8px solid #3b82f6; }
    .report-body { padding: 32px 36px; }
    .sec-title { background: #eff6ff; color: #1e3a8a; border-left: 5px solid #2563eb; padding: 8px 14px; font-weight: 700; margin: 24px 0 14px; border-radius: 4px; }
    .code-box { background: #0f172a; color: #e2e8f0; padding: 14px; border-radius: 8px; font-family: Consolas, monospace; font-size: 0.85rem; white-space: pre-wrap; word-break: break-word; }
    @media print {
        body { background: #fff; }
        .no-print { display: none !important; }
        .report-sheet { box-shadow: none; margin: 0; max-width: 100%; border-radius: 0; }
        .card { break-inside: avoid; }
    }
</style>
</head>
<body>
<div class="container py-3 no-print text-end" style="max-width:960px;">
    <a href="reports.php" class="btn btn-outline-secondary btn-sm me-2"><i class="bi bi-arrow-left"></i> Trang Báo cáo</a>
    <?php if ($pdfUrl): ?>
        <a href="<?= $e($pdfUrl) ?>" class="btn btn-danger btn-sm me-2"><i class="bi bi-file-earmark-pdf"></i> Tải PDF</a>
    <?php endif; ?>
    <?php if ($docxUrl): ?>
        <a href="<?= $e($docxUrl) ?>" class="btn btn-primary btn-sm me-2"><i class="bi bi-file-earmark-word"></i> Tải Word (.docx)</a>
    <?php endif; ?>
    <button onclick="window.print()" class="btn btn-dark btn-sm"><i class="bi bi-printer"></i> In báo cáo</button>
</div>
<div class="report-sheet">
    <div class="report-banner">
        <div class="text-info small fw-bold text-uppercase mb-1">AI Security Tool — Security Assessment Report</div>
        <h2 class="fw-bold mb-2"><?= $e($model['title']) ?></h2>
        <div class="text-light opacity-75">Mục tiêu: <strong><?= $e($model['target_summary']) ?></strong></div>
        <div class="small text-secondary mt-2">
            Loại: <?= $e($model['scan_type_summary']) ?> &nbsp;|&nbsp;
            Thời gian quét: <?= $e($model['scan_date_summary']) ?> &nbsp;|&nbsp;
            Xuất lúc: <?= $e($model['generated_at']) ?> &nbsp;|&nbsp;
            Người xuất: <?= $e($model['generated_by']) ?>
        </div>
    </div>
    <div class="report-body">
        <div class="row g-3 mb-4 text-center">
            <div class="col-md-3"><div class="p-3 rounded border bg-light"><div class="small text-muted">Đánh giá chung</div><div class="fs-5 fw-bold" style="color:#<?= $e($model['risk_hex']) ?>"><?= $e($model['risk']) ?></div></div></div>
            <div class="col-md-3"><div class="p-3 rounded border bg-light"><div class="small text-muted">Tổng lỗ hổng</div><div class="fs-4 fw-bold text-danger"><?= (int)$model['total_vulns'] ?></div></div></div>
            <div class="col-md-3"><div class="p-3 rounded border bg-light"><div class="small text-muted">Nghiêm trọng / Cao</div><div class="fs-4 fw-bold text-warning"><?= (int)($model['sev_counts']['critical'] + $model['sev_counts']['high']) ?></div></div></div>
            <div class="col-md-3"><div class="p-3 rounded border bg-light"><div class="small text-muted"><?= $model['total_files_scanned'] > 0 ? 'Số file đã quét' : 'Số lượt quét' ?></div><div class="fs-4 fw-bold text-primary"><?= (int)($model['total_files_scanned'] > 0 ? $model['total_files_scanned'] : $model['total_scans']) ?></div></div></div>
        </div>

        <?php if (!empty($model['languages'])): ?>
            <div class="mb-3">
                <strong>Ngôn ngữ đã phân tích:</strong>
                <?php foreach ($model['languages'] as $lang => $cnt): ?>
                    <span class="badge bg-primary bg-opacity-10 text-primary border me-1"><?= $e($lang) ?> (<?= (int)$cnt ?>)</span>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>

        <div class="sec-title">1. BẢNG TỔNG HỢP LỖ HỔNG</div>
        <?php if (empty($model['findings'])): ?>
            <div class="alert alert-success">✅ Không phát hiện lỗ hổng bảo mật nào trong phạm vi quét.</div>
        <?php else: ?>
            <table class="table table-bordered table-sm align-middle">
                <thead class="table-dark">
                    <tr><th>#</th><th>Loại lỗ hổng</th><th>OWASP</th><th>Vị trí / File</th><th>Mức độ</th></tr>
                </thead>
                <tbody>
                <?php foreach ($model['findings'] as $idx => $f): ?>
                    <tr>
                        <td><?= $idx + 1 ?></td>
                        <td class="fw-semibold"><?= $e($f['type']) ?></td>
                        <td><?= $e($f['owasp']) ?></td>
                        <td><?= $e($f['scan_type'] === 'SAST' ? ($f['file'] . ' (Dòng ' . $f['line'] . ')') : $f['target']) ?></td>
                        <td><span class="badge" style="background:#<?= $e($f['severity']['hex']) ?>"><?= $e($f['severity']['label']) ?></span></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>

            <div class="sec-title">2. CHI TIẾT LỖ HỔNG &amp; MÃ VÁ AN TOÀN</div>
            <?php foreach ($model['findings'] as $idx => $f): ?>
                <div class="card mb-3 border-danger">
                    <div class="card-header d-flex justify-content-between align-items-center bg-danger bg-opacity-10">
                        <strong class="text-danger">#<?= $idx + 1 ?>. <?= $e($f['type']) ?> (<?= $e($f['owasp']) ?>)</strong>
                        <span class="badge" style="background:#<?= $e($f['severity']['hex']) ?>"><?= $e($f['severity']['label']) ?></span>
                    </div>
                    <div class="card-body">
                        <p class="mb-1"><strong>Vị trí:</strong> <?= $e($f['scan_type'] === 'SAST' ? ($f['file'] . ' — Dòng ' . $f['line']) : ($f['target'] . ' | ' . $f['line'])) ?><?= $f['language'] !== '' ? ' <span class="badge bg-secondary">' . $e($f['language']) . '</span>' : '' ?></p>
                        <?php if ($f['code'] !== ''): ?>
                            <p class="mb-1"><strong>Đoạn mã / Bằng chứng:</strong> <code><?= $e($f['code']) ?></code></p>
                        <?php endif; ?>
                        <?php if ($f['explain'] !== ''): ?>
                            <p class="mb-2"><strong>Phân tích:</strong> <?= $e($f['explain']) ?></p>
                        <?php endif; ?>
                        <?php if ($f['recommendation'] !== ''): ?>
                            <p class="mb-2 text-success"><strong>Khuyến nghị:</strong> <?= $e($f['recommendation']) ?></p>
                        <?php endif; ?>
                        <?php if ($f['fixed_code'] !== ''): ?>
                            <div class="fw-bold text-success small mb-1">Mã nguồn đã vá an toàn:</div>
                            <pre class="code-box mb-0"><?= $e($f['fixed_code']) ?></pre>
                        <?php endif; ?>
                    </div>
                </div>
            <?php endforeach; ?>
        <?php endif; ?>
    </div>
</div>
</body>
</html>
        <?php
        return ob_get_clean();
    }
}
