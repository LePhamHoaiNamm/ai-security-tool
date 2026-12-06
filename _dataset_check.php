<?php
require __DIR__ . '/analyzer.php';
$f = __DIR__ . '/dataset/WEB_APPLICATION_PAYLOADS.jsonl';
$items = getPayloadsFromDataset($f);
echo 'json_items=' . count($items) . PHP_EOL;
$lib = preprocessDatasetPayloads($items, 500);
echo 'lib=' . count($lib) . PHP_EOL;
$groups = [];
foreach ($lib as $e) {
    $groups[$e['group']] = ($groups[$e['group']] ?? 0) + 1;
}
echo 'groups=' . json_encode($groups) . PHP_EOL;
foreach (pickDiversePayloads($lib, 5) as $p) {
    echo $p['group'] . ' | ' . $p['type'] . ' | ' . substr($p['payload'], 0, 70) . PHP_EOL;
}
$csv = __DIR__ . '/dataset/csic_database.csv';
$csic = loadCsicAttackPayloads($csv, 40);
echo 'csic=' . count($csic) . PHP_EOL;
$cg = [];
foreach ($csic as $c) {
    $cg[$c['group']] = ($cg[$c['group']] ?? 0) + 1;
}
echo 'csic_groups=' . json_encode($cg) . PHP_EOL;
foreach (array_slice($csic, 0, 5) as $c) {
    echo $c['group'] . ' | ' . substr($c['payload'], 0, 90) . PHP_EOL;
}
$php = "<?php echo \$_GET['id']; mysqli_query(\$c, \"SELECT * FROM u WHERE id=\" . \$_GET['id']); ?>";
echo 'php_hits=' . count(regexPreFilter($php, 'a.php')) . PHP_EOL;
echo 'js_hits=' . count(regexPreFilter("eval(user); element.innerHTML = name;", 'a.js')) . PHP_EOL;
echo 'py_hits=' . count(regexPreFilter("os.system(cmd)", 'a.py')) . PHP_EOL;
echo 'java_hits=' . count(regexPreFilter("Runtime.getRuntime().exec(cmd);", 'A.java')) . PHP_EOL;
