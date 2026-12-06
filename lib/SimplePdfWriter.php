<?php
// lib/SimplePdfWriter.php
// Pure-PHP PDF 1.4 generator with embedded TrueType (CIDFontType2 / Identity-H)
// for 100% Vietnamese Unicode rendering, selectable text (/ToUnicode), tables,
// colored severity badges, shaded code boxes, headers & footers. Zero external libraries.

class SimpleTtfParser {
    public string $raw;
    public int $unitsPerEm = 2048;
    public int $ascender = 1854;
    public int $descender = -434;
    public array $bbox = [-500, -400, 2000, 2000];
    public int $numGlyphs = 0;
    public array $glyphWidths = []; // gid => width in 1000-em PDF units
    public array $charToGid = [];   // unicode cp => gid
    public array $usedGids = [];    // gid => unicode cp

    public function __construct(string $fontPath) {
        $data = @file_get_contents($fontPath);
        if ($data === false || strlen($data) < 12) {
            throw new RuntimeException("Cannot read TrueType font: $fontPath");
        }
        $this->raw = $data;
        $this->parse();
    }

    private function u16(int $off): int {
        return (ord($this->raw[$off]) << 8) | ord($this->raw[$off + 1]);
    }

    private function s16(int $off): int {
        $v = $this->u16($off);
        return $v >= 32768 ? $v - 65536 : $v;
    }

    private function u32(int $off): int {
        $u = unpack('N', substr($this->raw, $off, 4));
        return $u[1];
    }

    private function parse(): void {
        $numTables = $this->u16(4);
        $tables = [];
        for ($i = 0; $i < $numTables; $i++) {
            $pos = 12 + $i * 16;
            $tag = substr($this->raw, $pos, 4);
            $tables[$tag] = [
                'offset' => $this->u32($pos + 8),
                'length' => $this->u32($pos + 12),
            ];
        }

        // head
        if (isset($tables['head'])) {
            $o = $tables['head']['offset'];
            $this->unitsPerEm = max(1, $this->u16($o + 18));
            $scale = 1000.0 / $this->unitsPerEm;
            $this->bbox = [
                (int)round($this->s16($o + 36) * $scale),
                (int)round($this->s16($o + 38) * $scale),
                (int)round($this->s16($o + 40) * $scale),
                (int)round($this->s16($o + 42) * $scale),
            ];
        }

        // hhea
        $numHMetrics = 1;
        if (isset($tables['hhea'])) {
            $o = $tables['hhea']['offset'];
            $scale = 1000.0 / $this->unitsPerEm;
            $this->ascender = (int)round($this->s16($o + 4) * $scale);
            $this->descender = (int)round($this->s16($o + 6) * $scale);
            $numHMetrics = $this->u16($o + 34);
        }

        // maxp
        if (isset($tables['maxp'])) {
            $this->numGlyphs = $this->u16($tables['maxp']['offset'] + 4);
        }

        // hmtx
        if (isset($tables['hmtx'])) {
            $o = $tables['hmtx']['offset'];
            $scale = 1000.0 / $this->unitsPerEm;
            $lastW = 500;
            for ($g = 0; $g < $numHMetrics; $g++) {
                $w = (int)round($this->u16($o + $g * 4) * $scale);
                $this->glyphWidths[$g] = $w;
                $lastW = $w;
            }
            for ($g = $numHMetrics; $g < $this->numGlyphs; $g++) {
                $this->glyphWidths[$g] = $lastW;
            }
        }

        // cmap: prefer Platform 3 Encoding 1 (Windows Unicode BMP Format 4) or Platform 3 Encoding 10 (Format 12)
        if (isset($tables['cmap'])) {
            $o = $tables['cmap']['offset'];
            $numSub = $this->u16($o + 2);
            $sub4 = null;
            $sub12 = null;
            for ($i = 0; $i < $numSub; $i++) {
                $p = $o + 4 + $i * 8;
                $pid = $this->u16($p);
                $eid = $this->u16($p + 2);
                $subOff = $o + $this->u32($p + 4);
                $fmt = $this->u16($subOff);
                if ($fmt === 12 && ($pid === 3 && $eid === 10 || $pid === 0)) {
                    $sub12 = $subOff;
                } elseif ($fmt === 4 && (($pid === 3 && $eid === 1) || $pid === 0)) {
                    if ($sub4 === null || $pid === 3) $sub4 = $subOff;
                }
            }
            if ($sub4 !== null) $this->parseCmap4($sub4);
            if ($sub12 !== null) $this->parseCmap12($sub12);
        }
    }

    private function parseCmap4(int $off): void {
        $segCount = $this->u16($off + 6) >> 1;
        $endCodeOff = $off + 14;
        $startCodeOff = $endCodeOff + $segCount * 2 + 2;
        $idDeltaOff = $startCodeOff + $segCount * 2;
        $idRangeOff = $idDeltaOff + $segCount * 2;

        for ($i = 0; $i < $segCount; $i++) {
            $endCode = $this->u16($endCodeOff + $i * 2);
            $startCode = $this->u16($startCodeOff + $i * 2);
            if ($startCode === 0xFFFF && $endCode === 0xFFFF) break;
            $idDelta = $this->s16($idDeltaOff + $i * 2);
            $roPos = $idRangeOff + $i * 2;
            $idRange = $this->u16($roPos);

            for ($cp = $startCode; $cp <= $endCode; $cp++) {
                if ($idRange === 0) {
                    $gid = ($cp + $idDelta) & 0xFFFF;
                } else {
                    $glyphAddr = $roPos + $idRange + ($cp - $startCode) * 2;
                    $gid = $this->u16($glyphAddr);
                    if ($gid !== 0) $gid = ($gid + $idDelta) & 0xFFFF;
                }
                if ($gid !== 0) {
                    $this->charToGid[$cp] = $gid;
                }
            }
        }
    }

    private function parseCmap12(int $off): void {
        $nGroups = $this->u32($off + 12);
        $p = $off + 16;
        for ($i = 0; $i < $nGroups; $i++) {
            $start = $this->u32($p);
            $end = $this->u32($p + 4);
            $startGid = $this->u32($p + 8);
            $p += 12;
            // Limit huge astral planes to BMP + common symbols to keep memory light
            if ($start > 0xFFFF) continue;
            $endClamped = min($end, 0xFFFF);
            for ($cp = $start; $cp <= $endClamped; $cp++) {
                $this->charToGid[$cp] = $startGid + ($cp - $start);
            }
        }
    }

    public function getGid(int $cp): int {
        $gid = $this->charToGid[$cp] ?? ($this->charToGid[0x20] ?? 0);
        if (!isset($this->usedGids[$gid])) {
            $this->usedGids[$gid] = $cp;
        }
        return $gid;
    }

    public function getCharWidth(int $cp, float $fontSizePt): float {
        $gid = $this->charToGid[$cp] ?? ($this->charToGid[0x20] ?? 0);
        $w = $this->glyphWidths[$gid] ?? 500;
        return ($w / 1000.0) * $fontSizePt;
    }

    public function encodeUtf8ToHex(string $text): string {
        $u32 = @mb_convert_encoding($text, 'UCS-4BE', 'UTF-8');
        if ($u32 === false || $u32 === '') return '';
        $cps = unpack('N*', $u32);
        $hex = '';
        foreach ($cps as $cp) {
            if ($cp === 0x0D || $cp === 0x0A) continue;
            if ($cp === 0x09) $cp = 0x20;
            $gid = $this->getGid($cp);
            $hex .= sprintf('%04X', $gid);
        }
        return $hex;
    }

    public function measureText(string $text, float $fontSizePt): float {
        $u32 = @mb_convert_encoding($text, 'UCS-4BE', 'UTF-8');
        if ($u32 === false || $u32 === '') return 0.0;
        $cps = unpack('N*', $u32);
        $total = 0.0;
        foreach ($cps as $cp) {
            if ($cp === 0x0D || $cp === 0x0A) continue;
            if ($cp === 0x09) $cp = 0x20;
            $total += $this->getCharWidth($cp, $fontSizePt);
        }
        return $total;
    }

    public function buildWidthsArray(): string {
        $gids = array_keys($this->usedGids);
        sort($gids);
        if (empty($gids)) return '[0 [500]]';
        $parts = [];
        foreach ($gids as $gid) {
            $w = $this->glyphWidths[$gid] ?? 500;
            $parts[] = $gid . ' [' . $w . ']';
        }
        return '[' . implode(' ', $parts) . ']';
    }

    public function buildToUnicodeCmap(): string {
        $gids = $this->usedGids;
        ksort($gids);
        $cmap = "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n"
            . "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n"
            . "/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n"
            . "1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n";
        $chunks = array_chunk($gids, 100, true);
        foreach ($chunks as $chunk) {
            $cmap .= count($chunk) . " beginbfchar\n";
            foreach ($chunk as $gid => $cp) {
                $cmap .= sprintf("<%04X> <%04X>\n", $gid, $cp & 0xFFFF);
            }
            $cmap .= "endbfchar\n";
        }
        $cmap .= "endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n";
        return $cmap;
    }
}

class SimplePdfWriter {
    private float $pageW = 595.28; // A4 width in pt
    private float $pageH = 841.89; // A4 height in pt
    private float $marginL = 42.0;
    private float $marginR = 42.0;
    private float $marginT = 46.0;
    private float $marginB = 46.0;
    private float $y = 46.0; // distance from TOP in pt

    private array $pages = [];
    private int $currentPage = -1;
    /** @var array<string, SimpleTtfParser> */
    private array $fonts = [];
    private array $fontMeta = [];
    private string $footerText = 'AI Security Tool — Báo cáo Đánh giá Bảo mật';

    public function __construct() {
        $regPath = self::findFont([
            'C:/Windows/Fonts/arial.ttf',
            'C:/Windows/Fonts/tahoma.ttf',
            'C:/Windows/Fonts/segoeui.ttf',
            '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf',
            '/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf',
        ]);
        $boldPath = self::findFont([
            'C:/Windows/Fonts/arialbd.ttf',
            'C:/Windows/Fonts/tahomabd.ttf',
            'C:/Windows/Fonts/segoeuib.ttf',
            '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf',
            '/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf',
        ]) ?? $regPath;
        $monoPath = self::findFont([
            'C:/Windows/Fonts/consola.ttf',
            'C:/Windows/Fonts/cour.ttf',
            '/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf',
        ]) ?? $regPath;

        if ($regPath === null) {
            throw new RuntimeException('Không tìm thấy font TrueType Unicode trên hệ thống để tạo PDF.');
        }

        $this->fonts['F1'] = new SimpleTtfParser($regPath);
        $this->fontMeta['F1'] = ['name' => 'ReportSansRegular', 'path' => $regPath];
        $this->fonts['F2'] = ($boldPath === $regPath) ? $this->fonts['F1'] : new SimpleTtfParser($boldPath);
        $this->fontMeta['F2'] = ['name' => 'ReportSansBold', 'path' => $boldPath];
        $this->fonts['F3'] = ($monoPath === $regPath) ? $this->fonts['F1'] : new SimpleTtfParser($monoPath);
        $this->fontMeta['F3'] = ['name' => 'ReportMono', 'path' => $monoPath];

        $this->addPage();
    }

    private static function findFont(array $candidates): ?string {
        foreach ($candidates as $p) {
            if (is_readable($p)) return $p;
        }
        return null;
    }

    public function setFooterText(string $text): void {
        $this->footerText = $text;
    }

    public function contentWidth(): float {
        return $this->pageW - $this->marginL - $this->marginR;
    }

    public function addPage(): void {
        $this->pages[] = '';
        $this->currentPage = count($this->pages) - 1;
        $this->y = $this->marginT;
    }

    public function ensureSpace(float $heightNeeded): void {
        if ($this->y + $heightNeeded > ($this->pageH - $this->marginB - 14)) {
            $this->addPage();
        }
    }

    private function py(float $topY): float {
        return $this->pageH - $topY;
    }

    private function rgbFill(array $rgb): string {
        return sprintf('%.3F %.3F %.3F rg', $rgb[0] / 255, $rgb[1] / 255, $rgb[2] / 255);
    }

    private function rgbStroke(array $rgb): string {
        return sprintf('%.3F %.3F %.3F RG', $rgb[0] / 255, $rgb[1] / 255, $rgb[2] / 255);
    }

    private function out(string $cmd): void {
        $this->pages[$this->currentPage] .= $cmd . "\n";
    }

    public function drawRect(float $x, float $topY, float $w, float $h, ?array $fillRgb = null, ?array $strokeRgb = null, float $lineWidth = 0.6): void {
        $yBottom = $this->py($topY + $h);
        $this->out('q');
        if ($fillRgb !== null) $this->out($this->rgbFill($fillRgb));
        if ($strokeRgb !== null) {
            $this->out(sprintf('%.2F w', $lineWidth));
            $this->out($this->rgbStroke($strokeRgb));
        }
        $op = ($fillRgb !== null && $strokeRgb !== null) ? 'B' : ($fillRgb !== null ? 'f' : 'S');
        $this->out(sprintf('%.2F %.2F %.2F %.2F re %s', $x, $yBottom, $w, $h, $op));
        $this->out('Q');
    }

    private function drawTextLine(float $x, float $baselineTopY, string $text, string $fontKey, float $size, array $rgb): void {
        $hex = $this->fonts[$fontKey]->encodeUtf8ToHex($text);
        if ($hex === '') return;
        $this->out('BT');
        $this->out($this->rgbFill($rgb));
        $this->out(sprintf('/%s %.2F Tf', $fontKey, $size));
        $this->out(sprintf('%.2F %.2F Td', $x, $this->py($baselineTopY)));
        $this->out('<' . $hex . '> Tj');
        $this->out('ET');
    }

    public function wrapText(string $text, string $fontKey, float $size, float $maxW): array {
        $font = $this->fonts[$fontKey];
        $paragraphs = preg_split('/\r\n|\r|\n/', $text);
        $lines = [];

        foreach ($paragraphs as $para) {
            if ($para === '') {
                $lines[] = '';
                continue;
            }
            $words = preg_split('/(\s+)/u', $para, -1, PREG_SPLIT_DELIM_CAPTURE | PREG_SPLIT_NO_EMPTY);
            $current = '';
            foreach ($words as $word) {
                $candidate = $current . $word;
                if ($font->measureText($candidate, $size) <= $maxW) {
                    $current = $candidate;
                } else {
                    if ($current !== '' && trim($current) !== '') {
                        $lines[] = rtrim($current);
                        $current = ltrim($word);
                    } else {
                        $current = $word;
                    }
                    // Hard-break a single long token (like a URL or code line)
                    while ($font->measureText($current, $size) > $maxW && mb_strlen($current, 'UTF-8') > 1) {
                        $lo = 1;
                        $hi = mb_strlen($current, 'UTF-8');
                        while ($lo < $hi) {
                            $mid = intdiv($lo + $hi + 1, 2);
                            $sub = mb_substr($current, 0, $mid, 'UTF-8');
                            if ($font->measureText($sub, $size) <= $maxW) $lo = $mid;
                            else $hi = $mid - 1;
                        }
                        $lines[] = mb_substr($current, 0, max(1, $lo), 'UTF-8');
                        $current = mb_substr($current, max(1, $lo), null, 'UTF-8');
                    }
                }
            }
            if ($current !== '') {
                $lines[] = rtrim($current);
            }
        }
        return empty($lines) ? [''] : $lines;
    }

    public function addBanner(string $title, string $subtitle, string $metaLine = ''): void {
        $w = $this->contentWidth();
        $h = ($metaLine !== '') ? 76.0 : 60.0;
        $this->ensureSpace($h + 12);
        $this->drawRect($this->marginL, $this->y, $w, $h, [17, 24, 39], null);
        $this->drawRect($this->marginL, $this->y, 6, $h, [59, 130, 246], null);
        $this->drawTextLine($this->marginL + 18, $this->y + 24, $title, 'F2', 16, [255, 255, 255]);
        $this->drawTextLine($this->marginL + 18, $this->y + 44, $subtitle, 'F1', 10, [203, 213, 225]);
        if ($metaLine !== '') {
            $this->drawTextLine($this->marginL + 18, $this->y + 62, $metaLine, 'F1', 8.5, [148, 163, 184]);
        }
        $this->y += $h + 14;
    }

    public function addSectionHeading(string $title): void {
        $w = $this->contentWidth();
        $this->ensureSpace(30);
        $this->drawRect($this->marginL, $this->y, $w, 22, [239, 246, 255], [191, 219, 254], 0.5);
        $this->drawRect($this->marginL, $this->y, 4, 22, [37, 99, 235], null);
        $this->drawTextLine($this->marginL + 10, $this->y + 15, $title, 'F2', 11.5, [30, 58, 138]);
        $this->y += 28;
    }

    public function addParagraph(string $text, array $opts = []): void {
        $fontKey = !empty($opts['bold']) ? 'F2' : (!empty($opts['mono']) ? 'F3' : 'F1');
        $size = (float)($opts['size'] ?? 9.5);
        $rgb = $opts['color'] ?? [31, 41, 55];
        $lineH = $size * 1.42;
        $indent = (float)($opts['indent'] ?? 0);
        $maxW = $this->contentWidth() - $indent;
        $lines = $this->wrapText($text, $fontKey, $size, $maxW);
        foreach ($lines as $ln) {
            $this->ensureSpace($lineH);
            if ($ln !== '') {
                $this->drawTextLine($this->marginL + $indent, $this->y + $size, $ln, $fontKey, $size, $rgb);
            }
            $this->y += $lineH;
        }
        $this->y += (float)($opts['after'] ?? 4);
    }

    public function addKpiRow(array $cards): void {
        $count = count($cards);
        if ($count === 0) return;
        $gap = 8.0;
        $totalW = $this->contentWidth();
        $cardW = ($totalW - $gap * ($count - 1)) / $count;
        $cardH = 46.0;
        $this->ensureSpace($cardH + 10);

        foreach ($cards as $i => $c) {
            $x = $this->marginL + $i * ($cardW + $gap);
            $accent = $c['accent'] ?? [59, 130, 246];
            $bg = $c['bg'] ?? [248, 250, 252];
            $this->drawRect($x, $this->y, $cardW, $cardH, $bg, [226, 232, 240], 0.6);
            $this->drawRect($x, $this->y, $cardW, 3.5, $accent, null);
            $this->drawTextLine($x + 8, $this->y + 16, (string)($c['label'] ?? ''), 'F1', 8, [100, 116, 139]);
            $this->drawTextLine($x + 8, $this->y + 36, (string)($c['value'] ?? ''), 'F2', 15, $accent);
        }
        $this->y += $cardH + 12;
    }

    public function addTable(array $headers, array $rows, array $colWidthsPct = []): void {
        $totalW = $this->contentWidth();
        $numCols = max(count($headers), !empty($rows) ? count($rows[0]) : 1);
        $widths = [];
        for ($i = 0; $i < $numCols; $i++) {
            $pct = $colWidthsPct[$i] ?? (100.0 / $numCols);
            $widths[] = $totalW * ($pct / 100.0);
        }

        $drawHeader = function () use ($headers, $widths) {
            $hH = 20.0;
            $this->ensureSpace($hH + 18);
            $x = $this->marginL;
            foreach ($headers as $i => $h) {
                $w = $widths[$i];
                $this->drawRect($x, $this->y, $w, $hH, [30, 41, 59], [51, 65, 85], 0.4);
                $txt = $this->wrapText((string)$h, 'F2', 8.5, $w - 8)[0] ?? '';
                $this->drawTextLine($x + 4, $this->y + 13.5, $txt, 'F2', 8.5, [255, 255, 255]);
                $x += $w;
            }
            $this->y += $hH;
        };

        $drawHeader();

        foreach ($rows as $rIdx => $row) {
            $cellLines = [];
            $maxLines = 1;
            $size = 8.3;
            $lineH = 11.5;
            foreach ($row as $i => $cell) {
                $text = is_array($cell) ? (string)($cell['text'] ?? '') : (string)$cell;
                $fontKey = (is_array($cell) && !empty($cell['bold'])) ? 'F2' : 'F1';
                $wrapped = $this->wrapText($text, $fontKey, $size, $widths[$i] - 8);
                if (count($wrapped) > 4) {
                    $wrapped = array_slice($wrapped, 0, 4);
                    $wrapped[3] .= '...';
                }
                $cellLines[$i] = $wrapped;
                if (count($wrapped) > $maxLines) $maxLines = count($wrapped);
            }
            $rowH = max(18.0, $maxLines * $lineH + 7.0);
            if ($this->y + $rowH > ($this->pageH - $this->marginB - 14)) {
                $this->addPage();
                $drawHeader();
            }

            $x = $this->marginL;
            $bgDefault = ($rIdx % 2 === 1) ? [248, 250, 252] : [255, 255, 255];
            foreach ($row as $i => $cell) {
                $w = $widths[$i];
                $bg = (is_array($cell) && isset($cell['bg'])) ? $cell['bg'] : $bgDefault;
                $color = (is_array($cell) && isset($cell['color'])) ? $cell['color'] : [31, 41, 55];
                $fontKey = (is_array($cell) && !empty($cell['bold'])) ? 'F2' : 'F1';
                $this->drawRect($x, $this->y, $w, $rowH, $bg, [203, 213, 225], 0.4);
                foreach ($cellLines[$i] as $li => $ln) {
                    if ($ln !== '') {
                        $this->drawTextLine($x + 4, $this->y + 11.5 + $li * $lineH, $ln, $fontKey, $size, $color);
                    }
                }
                $x += $w;
            }
            $this->y += $rowH;
        }
        $this->y += 10;
    }

    public function addCodeBox(string $code, string $label = ''): void {
        if ($label !== '') {
            $this->ensureSpace(22);
            $this->drawTextLine($this->marginL, $this->y + 10, $label, 'F2', 8.8, [6, 95, 70]);
            $this->y += 14;
        }
        $code = str_replace("\t", '    ', $code);
        if (strlen($code) > 4000) {
            $code = substr($code, 0, 4000) . "\n... (đã rút gọn)";
        }
        $w = $this->contentWidth();
        $size = 7.8;
        $lineH = 10.6;
        $lines = $this->wrapText($code, 'F3', $size, $w - 16);

        // Render in page-safe chunks so long code blocks cleanly paginate
        $idx = 0;
        $total = count($lines);
        while ($idx < $total) {
            $avail = ($this->pageH - $this->marginB - 14) - $this->y - 12;
            $canFit = max(1, (int)floor($avail / $lineH));
            if ($avail < $lineH + 10) {
                $this->addPage();
                continue;
            }
            $chunk = array_slice($lines, $idx, $canFit);
            $boxH = count($chunk) * $lineH + 10;
            $this->drawRect($this->marginL, $this->y, $w, $boxH, [243, 244, 246], [209, 213, 219], 0.5);
            $this->drawRect($this->marginL, $this->y, 3.5, $boxH, [16, 185, 129], null);
            foreach ($chunk as $li => $ln) {
                if ($ln !== '') {
                    $this->drawTextLine($this->marginL + 9, $this->y + 12 + $li * $lineH, $ln, 'F3', $size, [17, 24, 39]);
                }
            }
            $this->y += $boxH + 6;
            $idx += count($chunk);
            if ($idx < $total) $this->addPage();
        }
    }

    public function addVulnCardHeader(string $title, string $severityLabel, array $badgeRgb, string $metaLine): void {
        $w = $this->contentWidth();
        $this->ensureSpace(44);
        $this->drawRect($this->marginL, $this->y, $w, 34, [254, 242, 242], [252, 165, 165], 0.6);
        $this->drawRect($this->marginL, $this->y, 4.5, 34, $badgeRgb, null);
        $titleClip = $this->wrapText($title, 'F2', 10, $w - 110)[0] ?? $title;
        $this->drawTextLine($this->marginL + 10, $this->y + 14, $titleClip, 'F2', 10, [153, 27, 27]);
        $this->drawTextLine($this->marginL + 10, $this->y + 27, $this->wrapText($metaLine, 'F1', 8.2, $w - 110)[0] ?? $metaLine, 'F1', 8.2, [75, 85, 99]);

        // Severity badge pill on right
        $badgeW = 84;
        $bx = $this->marginL + $w - $badgeW - 6;
        $this->drawRect($bx, $this->y + 8, $badgeW, 18, $badgeRgb, null);
        $tw = $this->fonts['F2']->measureText($severityLabel, 8.2);
        $this->drawTextLine($bx + max(4, ($badgeW - $tw) / 2), $this->y + 19.5, $severityLabel, 'F2', 8.2, [255, 255, 255]);
        $this->y += 40;
    }

    public function build(): string {
        // Stamp footers on every page
        $totalPages = count($this->pages);
        $savedPage = $this->currentPage;
        for ($p = 0; $p < $totalPages; $p++) {
            $this->currentPage = $p;
            $fy = $this->pageH - 26;
            $this->drawRect($this->marginL, $fy - 8, $this->contentWidth(), 0.5, [203, 213, 225], null);
            $this->drawTextLine($this->marginL, $fy + 4, $this->footerText, 'F1', 8, [107, 114, 128]);
            $pgStr = 'Trang ' . ($p + 1) . ' / ' . $totalPages;
            $pw = $this->fonts['F1']->measureText($pgStr, 8);
            $this->drawTextLine($this->pageW - $this->marginR - $pw, $fy + 4, $pgStr, 'F1', 8, [107, 114, 128]);
        }
        $this->currentPage = $savedPage;

        $objects = [];
        $addObj = function (string $body) use (&$objects): int {
            $objects[] = $body;
            return count($objects);
        };

        // Reserve obj 1 = Catalog, obj 2 = Pages
        $addObj('');
        $addObj('');

        // Embed unique TrueType fonts (F1, F2, F3)
        $fontObjIds = [];
        $embeddedByPath = [];
        foreach (['F1', 'F2', 'F3'] as $fk) {
            $path = $this->fontMeta[$fk]['path'];
            $font = $this->fonts[$fk];
            if (isset($embeddedByPath[$path])) {
                $fontObjIds[$fk] = $embeddedByPath[$path];
                continue;
            }
            $psName = $this->fontMeta[$fk]['name'];
            $rawLen = strlen($font->raw);
            $compressed = gzcompress($font->raw, 6);
            $fontFileId = $addObj("<< /Length " . strlen($compressed) . " /Length1 {$rawLen} /Filter /FlateDecode >>\nstream\n{$compressed}\nendstream");

            $bb = implode(' ', $font->bbox);
            $descId = $addObj("<< /Type /FontDescriptor /FontName /{$psName} /Flags 32 /FontBBox [{$bb}] /ItalicAngle 0 /Ascent {$font->ascender} /Descent {$font->descender} /CapHeight {$font->ascender} /StemV 80 /FontFile2 {$fontFileId} 0 R >>");

            $widthsStr = $font->buildWidthsArray();
            $cidFontId = $addObj("<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{$psName} /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor {$descId} 0 R /DW 500 /W {$widthsStr} /CIDToGIDMap /Identity >>");

            $cmapStream = gzcompress($font->buildToUnicodeCmap(), 6);
            $toUniId = $addObj("<< /Length " . strlen($cmapStream) . " /Filter /FlateDecode >>\nstream\n{$cmapStream}\nendstream");

            $type0Id = $addObj("<< /Type /Font /Subtype /Type0 /BaseFont /{$psName} /Encoding /Identity-H /DescendantFonts [{$cidFontId} 0 R] /ToUnicode {$toUniId} 0 R >>");
            $fontObjIds[$fk] = $type0Id;
            $embeddedByPath[$path] = $type0Id;
        }

        $fontRes = '/Font << /F1 ' . $fontObjIds['F1'] . ' 0 R /F2 ' . $fontObjIds['F2'] . ' 0 R /F3 ' . $fontObjIds['F3'] . ' 0 R >>';

        $pageIds = [];
        foreach ($this->pages as $content) {
            $comp = gzcompress($content, 6);
            $contentId = $addObj("<< /Length " . strlen($comp) . " /Filter /FlateDecode >>\nstream\n{$comp}\nendstream");
            $pageId = $addObj(sprintf(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2F %.2F] /Resources << %s >> /Contents %d 0 R >>",
                $this->pageW, $this->pageH, $fontRes, $contentId
            ));
            $pageIds[] = $pageId;
        }

        $kids = implode(' ', array_map(fn($id) => $id . ' 0 R', $pageIds));
        $objects[0] = "<< /Type /Catalog /Pages 2 0 R >>";
        $objects[1] = "<< /Type /Pages /Kids [{$kids}] /Count " . count($pageIds) . " >>";

        $pdf = "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n";
        $offsets = [0];
        foreach ($objects as $idx => $body) {
            $offsets[$idx + 1] = strlen($pdf);
            $pdf .= ($idx + 1) . " 0 obj\n" . $body . "\nendobj\n";
        }
        $xrefOffset = strlen($pdf);
        $count = count($objects) + 1;
        $pdf .= "xref\n0 {$count}\n0000000000 65535 f \n";
        for ($i = 1; $i < $count; $i++) {
            $pdf .= sprintf("%010d 00000 n \n", $offsets[$i]);
        }
        $pdf .= "trailer\n<< /Size {$count} /Root 1 0 R >>\nstartxref\n{$xrefOffset}\n%%EOF\n";
        return $pdf;
    }
}
