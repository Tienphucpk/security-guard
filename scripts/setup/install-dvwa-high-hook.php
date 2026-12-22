<?php
// Run with PHP CLI in the DVWA container. Instrument only the failed High outcome.
if (PHP_SAPI !== 'cli') exit(1);
$target = '/var/www/html/vulnerabilities/brute/source/high.php';
$source = file_get_contents($target);
$needle = '$html .= "<pre><br />Username and/or password incorrect.</pre>";';
$hook = "header('X-SG-DVWA-High-Auth: failure');";
if (strpos($source, $hook) !== false) exit(0);
if (substr_count($source, $needle) !== 1) {
    fwrite(STDERR, "Unrecognized DVWA High module; no changes applied.\n");
    exit(1);
}
$temp = tempnam(dirname($target), '.sg-hook-');
$updated = str_replace($needle, $hook . "\n\t\t" . $needle, $source);
if (file_put_contents($temp, $updated) !== strlen($updated) ||
    !chmod($temp, fileperms($target) & 0777) || !rename($temp, $target)) exit(1);
