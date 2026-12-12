<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Composer\InstalledVersions;
use Illuminate\Config\Repository as ConfigRepository;
use Illuminate\Container\Container;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Facade;
use Illuminate\Translation\ArrayLoader;
use Illuminate\Translation\Translator;
use Illuminate\Validation\Factory as ValidationFactory;
use Socket\Raw\Factory as SocketFactory;
use Sunspikes\ClamavValidator\ClamavValidatorException;
use Sunspikes\ClamavValidator\ClamavValidatorServiceProvider;
use Sunspikes\ClamavValidator\Rules\ClamAv;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Xenolope\Quahog\Client as QuahogClient;

$root = dirname(__DIR__, 2);
$casesDir = $root . '/conformance/cases';
$fixturesDir = $root . '/conformance/fixtures';
$vendorPkgDir = __DIR__ . '/vendor/sunspikes/clamav-validator';

if (!is_dir($fixturesDir)) {
    mkdir($fixturesDir, 0777, true);
}

$eicar = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$' . 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

// Clear any CLAMAV_* environment variables so config defaults are pure.
foreach (array_keys($_ENV) as $key) {
    if (str_starts_with((string) $key, 'CLAMAV_')) {
        unset($_ENV[$key]);
        putenv($key);
    }
}
foreach (array_keys($_SERVER) as $key) {
    if (str_starts_with((string) $key, 'CLAMAV_')) {
        unset($_SERVER[$key]);
    }
}

$tmpDir = sys_get_temp_dir() . '/clamav-conformance-' . getmypid();
if (!is_dir($tmpDir)) {
    mkdir($tmpDir, 0700, true);
}
$unixSock = $tmpDir . '/clamd.ctl';

$descriptors = [
    0 => ['pipe', 'r'],
    1 => ['pipe', 'w'],
    2 => ['pipe', 'w'],
];
$mockProc = proc_open(
    [PHP_BINARY, __DIR__ . '/mock_clamd.php', $unixSock],
    $descriptors,
    $pipes
);
if (!is_resource($mockProc)) {
    fwrite(STDERR, "Failed to start mock_clamd.php\n");
    exit(1);
}

$readyLine = fgets($pipes[1]);
if ($readyLine === false) {
    $stderr = stream_get_contents($pipes[2]);
    fwrite(STDERR, "mock_clamd.php failed to start: $stderr\n");
    exit(1);
}
$endpoints = json_decode(trim($readyLine), true, 512, JSON_THROW_ON_ERROR);

// Create deterministic sample files.
$sampleFiles = [
    'clean' => $tmpDir . '/clean.txt',
    'empty' => $tmpDir . '/empty.txt',
    'multichunk' => $tmpDir . '/multichunk.bin',
    'eicar' => $tmpDir . '/eicar.txt',
];
file_put_contents($sampleFiles['clean'], "Hello from ClamAV conformance test.\n");
file_put_contents($sampleFiles['empty'], '');
file_put_contents($sampleFiles['multichunk'], str_repeat('ABCD1234', 512)); // 4096 bytes > 1024-byte chunk
file_put_contents($sampleFiles['eicar'], $eicar);
$missingFile = $tmpDir . '/does-not-exist.txt';

// Find a guaranteed-unreachable TCP port by binding and immediately closing.
$closedSock = stream_socket_server('tcp://127.0.0.1:0');
$closedAddr = 'tcp://' . stream_socket_get_name($closedSock, false);
fclose($closedSock);

try {
    // -----------------------------------------------------------------------
    // 1. config-defaults.json
    // -----------------------------------------------------------------------
    $defaultConfig = require $vendorPkgDir . '/config/clamav.php';
    $defaultLangEn = require $vendorPkgDir . '/src/lang/en/validation.php';

    $container = new Container();
    $provider = new ClamavValidatorServiceProvider($container);

    $configCasesInput = json_decode(
        file_get_contents($casesDir . '/config-defaults.json'),
        true,
        512,
        JSON_THROW_ON_ERROR
    );

    $configFixtures = [];
    foreach ($configCasesInput['cases'] as $case) {
        $id = $case['id'];
        if ($case['kind'] === 'config_key') {
            $key = $case['key'];
            $configFixtures[] = [
                'id' => $id,
                'key' => $key,
                'default' => $defaultConfig[$key],
            ];
        } elseif ($case['kind'] === 'translation') {
            $configFixtures[] = [
                'id' => $id,
                'locale' => $case['locale'],
                'rule' => $case['rule'],
                'message' => $defaultLangEn[$case['rule']],
            ];
        } elseif ($case['kind'] === 'provider_rules') {
            $configFixtures[] = [
                'id' => $id,
                'rules' => array_keys($provider->getRules()),
            ];
        }
    }

    // -----------------------------------------------------------------------
    // 2. validation-rules.json
    // -----------------------------------------------------------------------
    $ruleCasesInput = json_decode(
        file_get_contents($casesDir . '/validation-rules.json'),
        true,
        512,
        JSON_THROW_ON_ERROR
    );

    $ruleFixtures = [];
    foreach ($ruleCasesInput['cases'] as $case) {
        $id = $case['id'];
        $kind = $case['kind'];

        if ($kind === 'ping' || $kind === 'version') {
            $addr = $endpoints['tcp_' . $case['tcp_target']];
            $sock = (new SocketFactory())->createClient($addr, 5);
            $quahog = new QuahogClient($sock, 5, PHP_NORMAL_READ);
            if ($kind === 'ping') {
                $ruleFixtures[] = [
                    'id' => $id,
                    'kind' => 'ping',
                    'pong' => $quahog->ping(),
                ];
            } else {
                $ruleFixtures[] = [
                    'id' => $id,
                    'kind' => 'version',
                    'version' => $quahog->version(),
                ];
            }
            continue;
        }

        // Resolve endpoints for this case.
        $unixPath = match ($case['unix_target']) {
            'scan' => $endpoints['unix_scan'],
            'dev_null' => '/dev/null',
            default => $tmpDir . '/nonexistent.ctl',
        };
        $tcpAddr = match ($case['tcp_target']) {
            'scan' => $endpoints['tcp_scan'],
            'error' => $endpoints['tcp_error'],
            'delay' => $endpoints['tcp_delay'],
            'malformed' => $endpoints['tcp_malformed'],
            default => $closedAddr,
        };

        $container = new Container();
        Container::setInstance($container);
        Facade::clearResolvedInstances();
        Facade::setFacadeApplication($container);

        $cfg = new ConfigRepository([
            'clamav' => [
                'preferred_socket' => $case['preferred_socket'],
                'unix_socket' => $unixPath,
                'tcp_socket' => $tcpAddr,
                'socket_connect_timeout' => $case['socket_connect_timeout'] ?? 5,
                'socket_read_timeout' => $case['socket_read_timeout'] ?? 5,
                'client_exceptions' => $case['client_exceptions'] ?? false,
                'skip_validation' => $case['skip_validation'] ?? false,
            ],
        ]);
        $container->instance('config', $cfg);
        Config::swap($cfg);

        $loader = new ArrayLoader();
        $loader->addMessages('en', 'validation', [
            'clamav' => $defaultLangEn['clamav'],
        ]);
        $translator = new Translator($loader, 'en');
        $factory = new ValidationFactory($translator, $container);
        $factory->extend('clamav', ClamAv::class . '@validate', $defaultLangEn['clamav']);

        $inputSpec = $case['input'];
        $value = match ($inputSpec['type']) {
            'file' => $sampleFiles[$inputSpec['content']],
            'files' => array_map(fn(string $c) => $c === 'missing' ? $missingFile : $sampleFiles[$c], $inputSpec['contents']),
            'missing_path' => $missingFile,
            'uploaded_file' => new UploadedFile(
                $sampleFiles[$inputSpec['content']],
                $inputSpec['content'] . '.txt',
                'text/plain',
                UPLOAD_ERR_OK,
                true
            ),
            'php_files_array' => ['tmp_name' => $sampleFiles[$inputSpec['content']]],
        };

        $validator = $factory->make(['file' => $value], ['file' => 'clamav']);

        $entry = [
            'id' => $id,
            'kind' => 'validate',
            'preferred_socket' => $case['preferred_socket'],
            'unix_target' => $case['unix_target'],
            'tcp_target' => $case['tcp_target'],
            'client_exceptions' => $case['client_exceptions'] ?? false,
            'skip_validation' => $case['skip_validation'] ?? false,
            'input' => $inputSpec,
        ];

        try {
            // Suppress deprecation/warning notices from malformed replies in quahog without masking exceptions.
            $passes = @$validator->passes();
            $entry['outcome'] = $passes ? 'pass' : 'fail';
            $entry['errors'] = $passes ? [] : $validator->errors()->get('file');
        } catch (ClamavValidatorException $e) {
            $msg = str_replace($missingFile, '<MISSING_FILE>', $e->getMessage());
            $msg = preg_replace('/127\.0\.0\.1:\d+/', '127.0.0.1:<PORT>', $msg);
            $entry['outcome'] = 'exception';
            $entry['exception_class'] = ClamavValidatorException::class;
            $entry['exception_prefix'] = match (true) {
                str_starts_with($msg, 'The file "') => 'forNonReadableFile',
                str_starts_with($msg, 'ClamAV scanner failed to scan file ') => 'forScanResult',
                str_starts_with($msg, 'ClamAV scanner client failed with error ') => 'forClientException',
                default => 'other',
            };
            $entry['exception_message_normalized'] = $msg;
        }

        $ruleFixtures[] = $entry;
    }

    $writeJson = static function (string $path, array $data): void {
        file_put_contents(
            $path,
            json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n"
        );
    };

    $writeJson($fixturesDir . '/config-defaults.json', [
        'schema' => 1,
        'cases' => $configFixtures,
    ]);
    $writeJson($fixturesDir . '/validation-rules.json', [
        'schema' => 1,
        'cases' => $ruleFixtures,
    ]);

    $packages = [];
    foreach ([
        'sunspikes/clamav-validator',
        'xenolope/quahog',
        'clue/socket-raw',
        'illuminate/config',
        'illuminate/container',
        'illuminate/support',
        'illuminate/translation',
        'illuminate/validation',
        'symfony/http-foundation',
    ] as $pkg) {
        if (InstalledVersions::isInstalled($pkg)) {
            $packages[$pkg] = InstalledVersions::getPrettyVersion($pkg);
        }
    }
    ksort($packages);

    $manifest = [
        'format_version' => 1,
        'generator' => 'conformance/php/generate.php',
        'php' => PHP_VERSION,
        'extensions' => [
            'sockets' => phpversion('sockets') ?: 'bundled',
        ],
        'packages' => $packages,
        'files' => [
            'config-defaults.json' => count($configFixtures),
            'validation-rules.json' => count($ruleFixtures),
        ],
        'total_cases' => count($configFixtures) + count($ruleFixtures),
    ];
    $writeJson($fixturesDir . '/manifest.json', $manifest);
} finally {
    proc_terminate($mockProc);
    foreach ($pipes as $p) {
        if (is_resource($p)) {
            fclose($p);
        }
    }
    proc_close($mockProc);
    foreach (glob($tmpDir . '/*') ?: [] as $f) {
        @unlink($f);
    }
    @rmdir($tmpDir);
}
