<?php
// lib/SimpleDocxWriter.php
// Pure-PHP OOXML (.docx) generator with full Vietnamese UTF-8 support.
// Uses SimpleZipWriter (no ZipArchive or Composer required).

require_once __DIR__ . '/SimpleZip.php';

class SimpleDocxWriter {
    private string $bodyXml = '';
    private string $docTitle = 'Báo cáo Đánh giá Bảo mật';
    private string $docAuthor = 'AI Security Tool';

    public function setMetadata(string $title, string $author = 'AI Security Tool'): void {
        $this->docTitle = $title;
        $this->docAuthor = $author;
    }

    private function esc(string $text): string {
        // Strip invalid XML 1.0 control characters (keep \t, \n, \r)
        $clean = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F]/', '', $text);
        return htmlspecialchars((string)$clean, ENT_XML1 | ENT_QUOTES, 'UTF-8');
    }

    /**
     * Add a formatted paragraph.
     * $opts: bold, italic, size (pt), color (hex 6), align (left|center|right|both),
     *        spaceBefore (twips), spaceAfter (twips), fill (hex 6), borderLeft (hex 6),
     *        font (default 'Segoe UI')
     */
    public function addParagraph(string $text, array $opts = []): void {
        $font = $opts['font'] ?? 'Segoe UI';
        $sizeHalfPt = (int)round(($opts['size'] ?? 10.5) * 2);
        $color = $opts['color'] ?? '1F2937';
        $bold = !empty($opts['bold']);
        $italic = !empty($opts['italic']);
        $align = $opts['align'] ?? 'left';
        $before = (int)($opts['spaceBefore'] ?? 40);
        $after = (int)($opts['spaceAfter'] ?? 100);
        $fill = $opts['fill'] ?? '';
        $borderLeft = $opts['borderLeft'] ?? '';
        $borderAll = $opts['borderAll'] ?? '';
        $indentLeft = (int)($opts['indentLeft'] ?? 0);

        $pPr = '<w:pPr>';
        $pPr .= '<w:jc w:val="' . $align . '"/>';
        $pPr .= '<w:spacing w:before="' . $before . '" w:after="' . $after . '" w:line="276" w:lineRule="auto"/>';
        if ($indentLeft > 0) {
            $pPr .= '<w:ind w:left="' . $indentLeft . '"/>';
        }
        if ($fill !== '') {
            $pPr .= '<w:shd w:val="clear" w:color="auto" w:fill="' . $fill . '"/>';
        }
        if ($borderLeft !== '' || $borderAll !== '') {
            $pPr .= '<w:pBdr>';
            if ($borderAll !== '') {
                foreach (['top', 'bottom', 'left', 'right'] as $side) {
                    $pPr .= '<w:' . $side . ' w:val="single" w:sz="6" w:space="6" w:color="' . $borderAll . '"/>';
                }
            }
            if ($borderLeft !== '') {
                $pPr .= '<w:left w:val="single" w:sz="24" w:space="8" w:color="' . $borderLeft . '"/>';
            }
            $pPr .= '</w:pBdr>';
        }
        $pPr .= '</w:pPr>';

        $rPr = '<w:rPr>';
        $rPr .= '<w:rFonts w:ascii="' . $font . '" w:hAnsi="' . $font . '" w:cs="' . $font . '"/>';
        if ($bold) $rPr .= '<w:b/>';
        if ($italic) $rPr .= '<w:i/>';
        $rPr .= '<w:color w:val="' . $color . '"/>';
        $rPr .= '<w:sz w:val="' . $sizeHalfPt . '"/><w:szCs w:val="' . $sizeHalfPt . '"/>';
        $rPr .= '</w:rPr>';

        $lines = preg_split('/\r\n|\r|\n/', $text);
        $runs = '';
        foreach ($lines as $idx => $line) {
            if ($idx > 0) {
                $runs .= '<w:r>' . $rPr . '<w:br/></w:r>';
            }
            $runs .= '<w:r>' . $rPr . '<w:t xml:space="preserve">' . $this->esc($line) . '</w:t></w:r>';
        }

        $this->bodyXml .= '<w:p>' . $pPr . $runs . '</w:p>';
    }

    /**
     * Add a paragraph with multiple styled inline runs:
     * [['text' => 'Label: ', 'bold' => true, 'color' => '111827'], ['text' => 'Value']]
     */
    public function addRichParagraph(array $segments, array $pOpts = []): void {
        $align = $pOpts['align'] ?? 'left';
        $before = (int)($pOpts['spaceBefore'] ?? 40);
        $after = (int)($pOpts['spaceAfter'] ?? 80);
        $fill = $pOpts['fill'] ?? '';
        $borderLeft = $pOpts['borderLeft'] ?? '';

        $pPr = '<w:pPr><w:jc w:val="' . $align . '"/>';
        $pPr .= '<w:spacing w:before="' . $before . '" w:after="' . $after . '" w:line="276" w:lineRule="auto"/>';
        if ($fill !== '') $pPr .= '<w:shd w:val="clear" w:color="auto" w:fill="' . $fill . '"/>';
        if ($borderLeft !== '') {
            $pPr .= '<w:pBdr><w:left w:val="single" w:sz="24" w:space="8" w:color="' . $borderLeft . '"/></w:pBdr>';
        }
        $pPr .= '</w:pPr>';

        $runs = '';
        foreach ($segments as $seg) {
            $font = $seg['font'] ?? 'Segoe UI';
            $sizeHalfPt = (int)round(($seg['size'] ?? 10.5) * 2);
            $color = $seg['color'] ?? '1F2937';
            $rPr = '<w:rPr><w:rFonts w:ascii="' . $font . '" w:hAnsi="' . $font . '" w:cs="' . $font . '"/>';
            if (!empty($seg['bold'])) $rPr .= '<w:b/>';
            if (!empty($seg['italic'])) $rPr .= '<w:i/>';
            $rPr .= '<w:color w:val="' . $color . '"/><w:sz w:val="' . $sizeHalfPt . '"/><w:szCs w:val="' . $sizeHalfPt . '"/>';
            if (!empty($seg['fill'])) {
                $rPr .= '<w:shd w:val="clear" w:color="auto" w:fill="' . $seg['fill'] . '"/>';
            }
            $rPr .= '</w:rPr>';
            $runs .= '<w:r>' . $rPr . '<w:t xml:space="preserve">' . $this->esc((string)($seg['text'] ?? '')) . '</w:t></w:r>';
        }
        $this->bodyXml .= '<w:p>' . $pPr . $runs . '</w:p>';
    }

    public function addHeading(string $text, int $level = 1): void {
        if ($level === 1) {
            $this->addParagraph($text, [
                'bold' => true, 'size' => 15, 'color' => '1E3A8A',
                'spaceBefore' => 240, 'spaceAfter' => 100,
                'borderLeft' => '2563EB', 'fill' => 'EFF6FF',
            ]);
        } elseif ($level === 2) {
            $this->addParagraph($text, [
                'bold' => true, 'size' => 12.5, 'color' => '1E40AF',
                'spaceBefore' => 180, 'spaceAfter' => 80,
            ]);
        } else {
            $this->addParagraph($text, [
                'bold' => true, 'size' => 11, 'color' => '111827',
                'spaceBefore' => 120, 'spaceAfter' => 60,
            ]);
        }
    }

    public function addCodeBlock(string $code, string $label = ''): void {
        if ($label !== '') {
            $this->addParagraph($label, [
                'bold' => true, 'size' => 9.5, 'color' => '065F46',
                'spaceBefore' => 80, 'spaceAfter' => 30,
            ]);
        }
        // Truncate overly huge blocks safely
        if (strlen($code) > 8000) {
            $code = substr($code, 0, 8000) . "\n... (đã rút gọn)";
        }
        $this->addParagraph($code, [
            'font' => 'Consolas',
            'size' => 8.5,
            'color' => '111827',
            'fill' => 'F3F4F6',
            'borderAll' => 'D1D5DB',
            'borderLeft' => '10B981',
            'spaceBefore' => 40,
            'spaceAfter' => 120,
        ]);
    }

    public function addDivider(): void {
        $this->bodyXml .= '<w:p><w:pPr><w:pBdr><w:bottom w:val="single" w:sz="6" w:space="1" w:color="CBD5E1"/></w:pBdr><w:spacing w:before="60" w:after="120"/></w:pPr></w:p>';
    }

    public function addPageBreak(): void {
        $this->bodyXml .= '<w:p><w:r><w:br w:type="page"/></w:r></w:p>';
    }

    /**
     * Add a styled table.
     * $headers: ['Col 1', 'Col 2', ...]
     * $rows: [['val1', 'val2'], ...] or cell arrays ['text'=>'...', 'fill'=>'...', 'color'=>'...', 'bold'=>true, 'align'=>'center']
     * $colWidthsPct: optional array of percentage widths summing ~100 (total width = 9360 twips for A4 with 0.85" margins)
     */
    public function addTable(array $headers, array $rows, array $colWidthsPct = []): void {
        $totalTwips = 9360;
        $numCols = max(count($headers), !empty($rows) ? count($rows[0]) : 1);
        $widths = [];
        for ($i = 0; $i < $numCols; $i++) {
            $pct = $colWidthsPct[$i] ?? (100 / $numCols);
            $widths[] = (int)round($totalTwips * ($pct / 100));
        }

        $xml = '<w:tbl>';
        $xml .= '<w:tblPr>';
        $xml .= '<w:tblW w:w="' . $totalTwips . '" w:type="dxa"/>';
        $xml .= '<w:tblBorders>';
        foreach (['top', 'left', 'bottom', 'right', 'insideH', 'insideV'] as $b) {
            $xml .= '<w:' . $b . ' w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>';
        }
        $xml .= '</w:tblBorders>';
        $xml .= '<w:tblCellMar>';
        $xml .= '<w:top w:w="80" w:type="dxa"/><w:bottom w:w="80" w:type="dxa"/>';
        $xml .= '<w:left w:w="110" w:type="dxa"/><w:right w:w="110" w:type="dxa"/>';
        $xml .= '</w:tblCellMar>';
        $xml .= '</w:tblPr>';
        $xml .= '<w:tblGrid>';
        foreach ($widths as $w) {
            $xml .= '<w:gridCol w:w="' . $w . '"/>';
        }
        $xml .= '</w:tblGrid>';

        // Header row
        if (!empty($headers)) {
            $xml .= '<w:tr><w:trPr><w:tblHeader/></w:trPr>';
            foreach ($headers as $i => $h) {
                $w = $widths[$i] ?? (int)($totalTwips / $numCols);
                $xml .= '<w:tc><w:tcPr><w:tcW w:w="' . $w . '" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="1E293B"/></w:tcPr>';
                $xml .= '<w:p><w:pPr><w:spacing w:before="20" w:after="20"/></w:pPr>';
                $xml .= '<w:r><w:rPr><w:rFonts w:ascii="Segoe UI" w:hAnsi="Segoe UI" w:cs="Segoe UI"/><w:b/><w:color w:val="FFFFFF"/><w:sz w:val="19"/><w:szCs w:val="19"/></w:rPr>';
                $xml .= '<w:t xml:space="preserve">' . $this->esc((string)$h) . '</w:t></w:r></w:p></w:tc>';
            }
            $xml .= '</w:tr>';
        }

        // Data rows
        foreach ($rows as $rIdx => $row) {
            $defaultFill = ($rIdx % 2 === 1) ? 'F8FAFC' : 'FFFFFF';
            $xml .= '<w:tr>';
            foreach ($row as $i => $cell) {
                $w = $widths[$i] ?? (int)($totalTwips / $numCols);
                if (is_array($cell)) {
                    $text = (string)($cell['text'] ?? '');
                    $fill = $cell['fill'] ?? $defaultFill;
                    $color = $cell['color'] ?? '1F2937';
                    $bold = !empty($cell['bold']);
                    $align = $cell['align'] ?? 'left';
                } else {
                    $text = (string)$cell;
                    $fill = $defaultFill;
                    $color = '1F2937';
                    $bold = false;
                    $align = 'left';
                }
                $xml .= '<w:tc><w:tcPr><w:tcW w:w="' . $w . '" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="' . $fill . '"/></w:tcPr>';
                $xml .= '<w:p><w:pPr><w:jc w:val="' . $align . '"/><w:spacing w:before="20" w:after="20"/></w:pPr>';
                $xml .= '<w:r><w:rPr><w:rFonts w:ascii="Segoe UI" w:hAnsi="Segoe UI" w:cs="Segoe UI"/>';
                if ($bold) $xml .= '<w:b/>';
                $xml .= '<w:color w:val="' . $color . '"/><w:sz w:val="18"/><w:szCs w:val="18"/></w:rPr>';
                $xml .= '<w:t xml:space="preserve">' . $this->esc($text) . '</w:t></w:r></w:p></w:tc>';
            }
            $xml .= '</w:tr>';
        }

        $xml .= '</w:tbl>';
        $this->bodyXml .= $xml;
        $this->addParagraph('', ['spaceBefore' => 20, 'spaceAfter' => 60, 'size' => 4]);
    }

    public function build(): string {
        $zip = new SimpleZipWriter();

        $contentTypes = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            . '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            . '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            . '<Default Extension="xml" ContentType="application/xml"/>'
            . '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            . '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
            . '<Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>'
            . '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
            . '</Types>';

        $rootRels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            . '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            . '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
            . '</Relationships>';

        $docRels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            . '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
            . '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>'
            . '</Relationships>';

        $styles = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            . '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            . '<w:docDefaults><w:rPrDefault><w:rPr>'
            . '<w:rFonts w:ascii="Segoe UI" w:hAnsi="Segoe UI" w:cs="Segoe UI"/>'
            . '<w:sz w:val="21"/><w:szCs w:val="21"/>'
            . '</w:rPr></w:rPrDefault></w:docDefaults>'
            . '</w:styles>';

        $footer = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            . '<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            . '<w:p><w:pPr><w:jc w:val="center"/></w:pPr>'
            . '<w:r><w:rPr><w:rFonts w:ascii="Segoe UI" w:hAnsi="Segoe UI"/><w:color w:val="6B7280"/><w:sz w:val="16"/></w:rPr>'
            . '<w:t xml:space="preserve">AI Security Tool — Báo cáo Bảo mật | Trang </w:t></w:r>'
            . '<w:r><w:fldChar w:fldCharType="begin"/></w:r>'
            . '<w:r><w:instrText xml:space="preserve"> PAGE </w:instrText></w:r>'
            . '<w:r><w:fldChar w:fldCharType="end"/></w:r>'
            . '<w:r><w:rPr><w:rFonts w:ascii="Segoe UI" w:hAnsi="Segoe UI"/><w:color w:val="6B7280"/><w:sz w:val="16"/></w:rPr>'
            . '<w:t xml:space="preserve"> / </w:t></w:r>'
            . '<w:r><w:fldChar w:fldCharType="begin"/></w:r>'
            . '<w:r><w:instrText xml:space="preserve"> NUMPAGES </w:instrText></w:r>'
            . '<w:r><w:fldChar w:fldCharType="end"/></w:r>'
            . '</w:p></w:ftr>';

        $nowIso = gmdate('Y-m-d\TH:i:s\Z');
        $coreProps = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            . '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            . 'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
            . 'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            . '<dc:title>' . $this->esc($this->docTitle) . '</dc:title>'
            . '<dc:creator>' . $this->esc($this->docAuthor) . '</dc:creator>'
            . '<dcterms:created xsi:type="dcterms:W3CDTF">' . $nowIso . '</dcterms:created>'
            . '<dcterms:modified xsi:type="dcterms:W3CDTF">' . $nowIso . '</dcterms:modified>'
            . '</cp:coreProperties>';

        // A4: 11906 x 16838 twips, margins 1273 twips (~2.25cm left/right => usable width ~9360 twips)
        $document = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            . '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
            . 'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            . '<w:body>' . $this->bodyXml
            . '<w:sectPr>'
            . '<w:footerReference w:type="default" r:id="rId2"/>'
            . '<w:pgSz w:w="11906" w:h="16838"/>'
            . '<w:pgMar w:top="1080" w:right="1273" w:bottom="1080" w:left="1273" w:header="708" w:footer="708" w:gutter="0"/>'
            . '</w:sectPr></w:body></w:document>';

        $zip->addFromString('[Content_Types].xml', $contentTypes);
        $zip->addFromString('_rels/.rels', $rootRels);
        $zip->addFromString('word/_rels/document.xml.rels', $docRels);
        $zip->addFromString('word/styles.xml', $styles);
        $zip->addFromString('word/footer1.xml', $footer);
        $zip->addFromString('docProps/core.xml', $coreProps);
        $zip->addFromString('word/document.xml', $document);

        return $zip->build();
    }
}
