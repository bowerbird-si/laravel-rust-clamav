#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Deterministic mock clamd server for PHP conformance fixture generation.
 *
 * Binds four ephemeral loopback TCP listeners (scan, error, delay, malformed) and one
 * Unix domain socket listener (scan), prints a single JSON line with their addresses,
 * and serves clamd commands until killed.
 *
 * Detects only the standard EICAR test string (assembled at runtime). Never real malware.
 */

$unixPath = $argv[1] ?? null;
if ($unixPath === null || $unixPath === '') {
    fwrite(STDERR, "usage: mock_clamd.php <unix-socket-path>\n");
    exit(1);
}

if (file_exists($unixPath)) {
    @unlink($unixPath);
}

$eicar = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$' . 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

function bindTcp(): array
{
    $server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
    if ($server === false) {
        fwrite(STDERR, "failed to bind TCP: $errstr ($errno)\n");
        exit(1);
    }
    stream_set_blocking($server, false);
    $name = stream_socket_get_name($server, false);
    return [$server, 'tcp://' . $name];
}

[$tcpScan, $tcpScanAddr] = bindTcp();
[$tcpError, $tcpErrorAddr] = bindTcp();
[$tcpDelay, $tcpDelayAddr] = bindTcp();
[$tcpMalformed, $tcpMalformedAddr] = bindTcp();

$unixScan = stream_socket_server('unix://' . $unixPath, $errno, $errstr);
if ($unixScan === false) {
    fwrite(STDERR, "failed to bind Unix socket: $errstr ($errno)\n");
    exit(1);
}
stream_set_blocking($unixScan, false);

$listeners = [
    (int) $tcpScan => ['socket' => $tcpScan, 'mode' => 'scan'],
    (int) $unixScan => ['socket' => $unixScan, 'mode' => 'scan'],
    (int) $tcpError => ['socket' => $tcpError, 'mode' => 'error'],
    (int) $tcpDelay => ['socket' => $tcpDelay, 'mode' => 'delay'],
    (int) $tcpMalformed => ['socket' => $tcpMalformed, 'mode' => 'malformed'],
];

echo json_encode([
    'tcp_scan' => $tcpScanAddr,
    'unix_scan' => $unixPath,
    'tcp_error' => $tcpErrorAddr,
    'tcp_delay' => $tcpDelayAddr,
    'tcp_malformed' => $tcpMalformedAddr,
], JSON_UNESCAPED_SLASHES) . "\n";
fflush(STDOUT);

function readExact($conn, int $len): ?string
{
    $buf = '';
    while (strlen($buf) < $len) {
        $chunk = fread($conn, $len - strlen($buf));
        if ($chunk === false || $chunk === '') {
            if (feof($conn)) {
                return null;
            }
            usleep(1000);
            continue;
        }
        $buf .= $chunk;
    }
    return $buf;
}

function handleClient($conn, string $mode, string $eicar): void
{
    stream_set_blocking($conn, true);
    stream_set_timeout($conn, 5);

    $prefix = readExact($conn, 1);
    if ($prefix === null) {
        fclose($conn);
        return;
    }

    if ($prefix === 'z') {
        $term = "\0";
    } elseif ($prefix === 'n') {
        $term = "\n";
    } else {
        fwrite($conn, "UNKNOWN COMMAND\n");
        fclose($conn);
        return;
    }

    $cmd = '';
    while (strlen($cmd) < 128) {
        $ch = readExact($conn, 1);
        if ($ch === null || $ch === $term) {
            break;
        }
        $cmd .= $ch;
    }

    if ($cmd === 'PING') {
        fwrite($conn, 'PONG' . $term);
        fclose($conn);
        return;
    }

    if ($cmd === 'VERSION') {
        fwrite($conn, 'ClamAV 1.4.0/27400/Mock' . $term);
        fclose($conn);
        return;
    }

    if ($cmd !== 'INSTREAM') {
        fwrite($conn, 'UNKNOWN COMMAND' . $term);
        fclose($conn);
        return;
    }

    $payload = '';
    while (true) {
        $lenBytes = readExact($conn, 4);
        if ($lenBytes === null) {
            fclose($conn);
            return;
        }
        $unpacked = unpack('Nlen', $lenBytes);
        $chunkLen = (int) $unpacked['len'];
        if ($chunkLen === 0) {
            break;
        }
        $chunk = readExact($conn, $chunkLen);
        if ($chunk === null) {
            fclose($conn);
            return;
        }
        $payload .= $chunk;
    }

    if ($mode === 'delay') {
        usleep(1_500_000);
        @fwrite($conn, 'stream: OK' . $term);
        @fclose($conn);
        return;
    }

    if ($mode === 'error') {
        fwrite($conn, 'stream: INSTREAM size limit exceeded. ERROR' . $term);
        fclose($conn);
        return;
    }

    if ($mode === 'malformed') {
        fwrite($conn, "GARBAGE" . $term);
        fclose($conn);
        return;
    }

    if (strpos($payload, $eicar) !== false) {
        fwrite($conn, 'stream: Eicar-Signature FOUND' . $term);
    } else {
        fwrite($conn, 'stream: OK' . $term);
    }
    fclose($conn);
}

while (true) {
    $read = [];
    foreach ($listeners as $entry) {
        $read[] = $entry['socket'];
    }
    $write = null;
    $except = null;
    $ready = @stream_select($read, $write, $except, 1);
    if ($ready === false) {
        break;
    }
    if ($ready === 0) {
        continue;
    }
    foreach ($read as $sock) {
        $mode = $listeners[(int) $sock]['mode'];
        $client = @stream_socket_accept($sock, 1);
        if ($client !== false) {
            handleClient($client, $mode, $eicar);
        }
    }
}
