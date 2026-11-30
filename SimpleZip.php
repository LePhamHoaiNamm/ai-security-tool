<?php
// lib/SimpleZip.php
// Pure-PHP ZIP writer & reader using built-in zlib (works even when php_zip.dll / ZipArchive is disabled).

class SimpleZipWriter {
    private array $entries = [];

    public function addFromString(string $name, string $content): void {
        $name = ltrim(str_replace('\\', '/', $name), '/');
        $this->entries[] = ['name' => $name, 'data' => $content];
    }

    public function build(): string {
        $localData = '';
        $centralDir = '';
        $offset = 0;

        $now = getdate();
        $dosTime = (($now['hours'] & 0x1F) << 11) | (($now['minutes'] & 0x3F) << 5) | ((int)($now['seconds'] / 2) & 0x1F);
        $dosDate = ((max(1980, $now['year']) - 1980) << 9) | (($now['mon'] & 0x0F) << 5) | ($now['mday'] & 0x1F);

        foreach ($this->entries as $entry) {
            $name = $entry['name'];
            $data = $entry['data'];
            $uncompLen = strlen($data);
            $crc = crc32($data);
            $compMethod = 0;
            $compData = $data;
            if (function_exists('gzdeflate') && $uncompLen > 0) {
                $deflated = @gzdeflate($data, 6);
                if ($deflated !== false && strlen($deflated) < $uncompLen) {
                    $compMethod = 8;
                    $compData = $deflated;
                }
            }
            $compLen = strlen($compData);
            $nameLen = strlen($name);
            $flags = 0x0800; // UTF-8 filename flag

            $localHeader = pack(
                'VvvvvvVVVvv',
                0x04034b50, // Local file header signature
                20,         // Version needed (2.0)
                $flags,
                $compMethod,
                $dosTime,
                $dosDate,
                $crc,
                $compLen,
                $uncompLen,
                $nameLen,
                0           // Extra field length
            );
            $localData .= $localHeader . $name . $compData;

            $centralHeader = pack(
                'VvvvvvvVVVvvvvvVV',
                0x02014b50, // Central file header signature
                20,         // Version made by
                20,         // Version needed
                $flags,
                $compMethod,
                $dosTime,
                $dosDate,
                $crc,
                $compLen,
                $uncompLen,
                $nameLen,
                0,          // Extra field length
                0,          // File comment length
                0,          // Disk number start
                0,          // Internal file attributes
                32,         // External file attributes
                $offset     // Relative offset of local header
            );
            $centralDir .= $centralHeader . $name;
            $offset += strlen($localHeader) + $nameLen + $compLen;
        }

        $count = count($this->entries);
        $eocd = pack(
            'VvvvvVVv',
            0x06054b50, // End of central directory signature
            0,          // Disk number
            0,          // Disk with central dir
            $count,
            $count,
            strlen($centralDir),
            $offset,
            0           // Comment length
        );

        return $localData . $centralDir . $eocd;
    }

    public function saveToFile(string $path): bool {
        return @file_put_contents($path, $this->build()) !== false;
    }
}

class SimpleZipReader {
    /**
     * Extract safe entries from a ZIP file into $destDir without requiring ZipArchive.
     * Returns ['extracted' => int, 'skipped' => string[]] or ['error' => string].
     */
    public static function extractSafe(string $zipPath, string $destDir, int $maxFileBytes = 512000): array {
        $raw = @file_get_contents($zipPath);
        if ($raw === false || strlen($raw) < 22) {
            return ['error' => 'Không đọc được file ZIP (file rỗng hoặc hỏng).'];
        }
        $len = strlen($raw);

        // Locate End of Central Directory (EOCD) signature 0x06054b50 from end (max comment 65535)
        $searchStart = max(0, $len - 65557);
        $eocdPos = strrpos(substr($raw, $searchStart), "\x50\x4b\x05\x06");
        if ($eocdPos === false) {
            return ['error' => 'File không phải định dạng ZIP hợp lệ.'];
        }
        $eocdPos += $searchStart;
        $eocd = unpack('Vsig/vdisk/vcdDisk/vcdEntries/vtotalEntries/VcdSize/VcdOffset/vcommentLen', substr($raw, $eocdPos, 22));
        if (!$eocd) {
            return ['error' => 'Cấu trúc thư mục trung tâm ZIP bị lỗi.'];
        }

        $cdOffset = $eocd['cdOffset'];
        $totalEntries = $eocd['totalEntries'];
        if ($cdOffset < 0 || $cdOffset >= $len) {
            return ['error' => 'Offset ZIP không hợp lệ.'];
        }

        $pos = $cdOffset;
        $extracted = 0;
        $skipped = [];

        for ($i = 0; $i < $totalEntries; $i++) {
            if ($pos + 46 > $len) break;
            $hdr = unpack(
                'Vsig/vverMade/vverNeed/vflags/vmethod/vtime/vdate/Vcrc/VcompSize/VuncompSize/vnameLen/vextraLen/vcommentLen/vdisk/vintAttr/VextAttr/VlocalOffset',
                substr($raw, $pos, 46)
            );
            if (!$hdr || $hdr['sig'] !== 0x02014b50) break;
            $name = substr($raw, $pos + 46, $hdr['nameLen']);
            $pos += 46 + $hdr['nameLen'] + $hdr['extraLen'] + $hdr['commentLen'];

            $normName = str_replace('\\', '/', $name);
            // Zip Slip protection
            if (strpos($normName, "\0") !== false || strpos($normName, '..') !== false
                || $normName === '' || $normName[0] === '/' || preg_match('/^[A-Za-z]:/', $normName)) {
                $skipped[] = $normName . ' (đường dẫn không an toàn — Zip Slip)';
                continue;
            }
            if (substr($normName, -1) === '/') continue; // directory entry

            if ($hdr['uncompSize'] > $maxFileBytes) {
                $skipped[] = $normName . ' (file > ' . (int)($maxFileBytes / 1024) . 'KB)';
                continue;
            }

            $lOff = $hdr['localOffset'];
            if ($lOff + 30 > $len) continue;
            $lh = unpack('Vsig/vver/vflags/vmethod/vtime/vdate/Vcrc/VcompSize/VuncompSize/vnameLen/vextraLen', substr($raw, $lOff, 30));
            if (!$lh || $lh['sig'] !== 0x04034b50) continue;

            $dataStart = $lOff + 30 + $lh['nameLen'] + $lh['extraLen'];
            $compSize = $hdr['compSize'];
            if ($dataStart + $compSize > $len) continue;
            $compData = substr($raw, $dataStart, $compSize);

            if ($hdr['method'] === 0) {
                $content = $compData;
            } elseif ($hdr['method'] === 8) {
                if (!function_exists('gzinflate')) {
                    return ['error' => 'PHP thiếu hàm gzinflate để giải nén ZIP.'];
                }
                $content = @gzinflate($compData);
                if ($content === false) {
                    $skipped[] = $normName . ' (lỗi giải nén deflate)';
                    continue;
                }
            } else {
                $skipped[] = $normName . ' (thuật toán nén không hỗ trợ: ' . $hdr['method'] . ')';
                continue;
            }

            if (strlen($content) > $maxFileBytes) {
                $skipped[] = $normName . ' (file sau giải nén > ' . (int)($maxFileBytes / 1024) . 'KB)';
                continue;
            }

            $dest = rtrim($destDir, '/\\') . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $normName);
            $dir = dirname($dest);
            if (!is_dir($dir) && !@mkdir($dir, 0700, true)) continue;
            if (@file_put_contents($dest, $content) !== false) {
                $extracted++;
            }
        }

        return ['extracted' => $extracted, 'skipped' => $skipped];
    }
}
