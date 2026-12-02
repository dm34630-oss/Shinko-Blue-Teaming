```php
#!/usr/bin/env php
<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "Shinko must be run from the command line.\n");
    exit(1);
}

const SHINKO_VERSION = '0.1.0';
const SHINKO_DATA_DIR = __DIR__ . '/data';

// ANSI Color Palette
$C_RESET  = "\033[0m";
$C_BOLD   = "\033[1m";
$C_RED    = "\033[38;5;203m";
$C_GREEN  = "\033[38;5;114m";
$C_PURPLE = "\033[38;5;177m";
$C_TERRA  = "\033[38;5;173m";
$C_MUTED  = "\033[38;5;245m";
$C_WHITE  = "\033[97m";

function clearScreen(): void
{
    echo "\033[2J\033[;H";
}

function isRoot(): bool
{
    return function_exists('posix_geteuid')
        ? posix_geteuid() === 0
        : (trim((string)shell_exec('id -u')) === '0');
}

function promptInput(string $label): string
{
    global $C_TERRA, $C_BOLD, $C_RESET;
    echo "{$C_BOLD}{$C_TERRA}shinko ({$label}) > {$C_RESET}";
    $line = fgets(STDIN);
    return $line === false ? 'exit' : trim($line);
}

function pauseForMenu(): void
{
    global $C_MUTED, $C_RESET;
    echo "\n{$C_MUTED}[Press ENTER to return to menu]{$C_RESET}";
    fgets(STDIN);
}

function runSystemCmd(string $cmd): array
{
    $descriptors = [
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];
    $process = proc_open($cmd, $descriptors, $pipes);
    if (!is_resource($process)) {
        return ['code' => 1, 'out' => '', 'err' => 'Failed to spawn process'];
    }

    $stdout = stream_get_contents($pipes[1]);
    $stderr = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($process);

    return [
        'code' => $code,
        'out'  => trim((string)$stdout),
        'err'  => trim((string)$stderr),
    ];
}

function printBanner(string $targetIface): void
{
    global $C_PURPLE, $C_TERRA, $C_MUTED, $C_GREEN, $C_RED, $C_BOLD, $C_RESET;

    $priv = isRoot()
        ? "{$C_GREEN}ROOT (Full Visibility){$C_RESET}"
        : "{$C_RED}USER (Run with sudo for PID/Firewall visibility){$C_RESET}";

    echo "{$C_BOLD}{$C_PURPLE}";
    echo "   _____ __    _       __        \n";
    echo "  / ___// /_  (_)___  / /______  \n";
    echo "  \\__ \\/ __ \\/ / __ \\/ //_/ __ \\ \n";
    echo " ___/ / / / / / / / / ,< / /_/ / \n";
    echo "/____/_/ /_/_/_/ /_/_/|_|\\____/  {$C_TERRA}[シンコウ v" . SHINKO_VERSION . "]{$C_RESET}\n";
    echo "{$C_MUTED}Blue Team Host & Network Defense Toolkit{$C_RESET}\n";
    echo str_repeat('─', 56) . "\n";
    echo " Target Scope : {$C_BOLD}{$C_TERRA}{$targetIface}{$C_RESET}\n";
    echo " Privilege    : {$priv}\n";
    echo str_repeat('─', 56) . "\n\n";
}

function moduleHostOverview(string $scope): void
{
    global $C_BOLD, $C_TERRA, $C_GREEN, $C_MUTED, $C_RED, $C_RESET;

    $hostname = gethostname() ?: 'unknown';
    $kernel   = php_uname('r');
    $uptime   = runSystemCmd('uptime -p')['out'] ?: 'N/A';

    echo "{$C_BOLD}Hostname :{$C_RESET} {$hostname}\n";
    echo "{$C_BOLD}Kernel   :{$C_RESET} {$kernel}\n";
    echo "{$C_BOLD}Uptime   :{$C_RESET} {$uptime}\n\n";

    echo "{$C_BOLD}{$C_TERRA}[Active Interfaces & IPv4/IPv6 Addresses]{$C_RESET}\n";
    $ipRes = runSystemCmd('ip -brief addr');
    if ($ipRes['code'] === 0 && $ipRes['out'] !== '') {
        foreach (explode("\n", $ipRes['out']) as $line) {
            if ($scope !== 'ALL' && !str_starts_with($line, $scope . ' ')) {
                continue;
            }
            $color = str_contains($line, 'UP') ? $C_GREEN : $C_MUTED;
            echo "  {$color}{$line}{$C_RESET}\n";
        }
    } else {
        echo "  {$C_RED}Unable to query interfaces via `ip`.{$C_RESET}\n";
    }

    echo "\n{$C_BOLD}{$C_TERRA}[Default Routes]{$C_RESET}\n";
    $routeRes = runSystemCmd('ip route show default');
    echo "  " . ($routeRes['out'] ?: "{$C_MUTED}No default route found{$C_RESET}") . "\n";
}

function moduleListeningPorts(): void
{
    global $C_BOLD, $C_RED, $C_TERRA, $C_GREEN, $C_WHITE, $C_RESET;

    $ssRes = runSystemCmd('ss -tulnpH');
    if ($ssRes['code'] !== 0) {
        echo "{$C_RED}[!] Failed to run `ss -tulnpH`: {$ssRes['err']}{$C_RESET}\n";
        return;
    }

    $riskyPorts = [21, 23, 69, 111, 135, 139, 445, 512, 513, 514, 2375, 3389, 5900];
    $lines = array_filter(explode("\n", $ssRes['out']));

    printf(
        "{$C_BOLD}%-6s %-26s %-10s %s{$C_RESET}\n",
        'PROTO',
        'LOCAL ADDRESS:PORT',
        'EXPOSURE',
        'PROCESS / PID'
    );
    echo str_repeat('─', 78) . "\n";

    foreach ($lines as $line) {
        $cols = preg_split('/\s+/', trim($line));
        if (count($cols) < 5) {
            continue;
        }

        $proto   = strtoupper($cols[0]);
        $local   = $cols[4];
        $procRaw = $cols[6] ?? (isRoot() ? 'kernel/unknown' : 'hidden (needs sudo)');

        $port = 0;
        if (preg_match('/:(\d+)$/', $local, $m)) {
            $port = (int)$m[1];
        }

        $isPublic = str_starts_with($local, '0.0.0.0:')
            || str_starts_with($local, '*:')
            || str_starts_with($local, '[::]:')
            || str_starts_with($local, ':::');

        $exposureLabel = $isPublic ? 'PUBLIC' : 'LOCAL';
        $rowColor      = $C_WHITE;

        if ($isPublic && in_array($port, $riskyPorts, true)) {
            $rowColor = $C_RED;
            $exposureLabel = 'WARN!';
        } elseif ($isPublic) {
            $rowColor = $C_TERRA;
        } else {
            $rowColor = $C_GREEN;
        }

        $procClean = $procRaw;
        if (preg_match('/\(\("([^"]+)",pid=(\d+)/', $procRaw, $pm)) {
            $procClean = "{$pm[1]} (pid={$pm[2]})";
        }

        printf(
            "{$rowColor}%-6s %-26s %-10s %s{$C_RESET}\n",
            $proto,
            $local,
            $exposureLabel,
            $procClean
        );
    }
}

if (!is_dir(SHINKO_DATA_DIR)) {
    mkdir(SHINKO_DATA_DIR, 0750, true);
}

clearScreen();
printBanner('ALL INTERFACES');

echo "{$C_MUTED}Enter a network interface to focus on (e.g., eth0, wlan0) or press ENTER for ALL:{$C_RESET}\n";
$scope = promptInput('scope');
if ($scope === '') {
    $scope = 'ALL';
}

$modules = [
    '1' => ['name' => 'Host & Network Overview',        'fn' => 'moduleHostOverview'],
    '2' => ['name' => 'Listening Sockets & PID Audit',  'fn' => 'moduleListeningPorts'],
    '3' => ['name' => 'Outbound Connection Triage',     'fn' => null],
    '4' => ['name' => 'Firewall Ruleset Audit',         'fn' => null],
    '5' => ['name' => 'Auth & SSH Brute-Force Hunt',    'fn' => null],
    '6' => ['name' => 'ARP Table & Rogue Neighbor Scan','fn' => null],
    '7' => ['name' => 'Network Baseline Snapshot/Diff', 'fn' => null],
];

while (true) {
    clearScreen();
    printBanner($scope);

    foreach ($modules as $key => $mod) {
        $status = $mod['fn'] && function_exists($mod['fn'])
            ? "{$C_GREEN}●{$C_RESET}"
            : "{$C_MUTED}○ (planned){$C_RESET}";
        echo "  {$C_BOLD}{$C_TERRA}[{$key}]{$C_RESET} {$mod['name']} {$status}\n";
    }

    echo "\n  {$C_BOLD}{$C_PURPLE}[S]{$C_RESET} Change Target Scope\n";
    echo "  {$C_BOLD}{$C_RED}[0]{$C_RESET} Exit\n\n";

    $choice = strtolower(promptInput('menu'));

    if ($choice === '0' || $choice === 'exit' || $choice === 'quit') {
        echo "{$C_PURPLE}Exiting Shinko. Stay sharp.{$C_RESET}\n";
        break;
    }

    if ($choice === 's') {
        $newScope = promptInput('new scope / ENTER for ALL');
        $scope = $newScope === '' ? 'ALL' : (preg_replace('/[^a-zA-Z0-9._:-]/', '', $newScope) ?: 'ALL');
        continue;
    }

    if (!isset($modules[$choice])) {
        echo "{$C_RED}[!] Invalid option.{$C_RESET}\n";
        sleep(1);
        continue;
    }

    $selected = $modules[$choice];
    if ($selected['fn'] === null || !function_exists($selected['fn'])) {
        echo "{$C_TERRA}[*] Module '{$selected['name']}' is queued next.{$C_RESET}\n";
        pauseForMenu();
        continue;
    }

    clearScreen();
    printBanner($scope);
    echo "{$C_BOLD}{$C_PURPLE}=== {$selected['name']} ==={$C_RESET}\n\n";
    ($selected['fn'])($scope);
    pauseForMenu();
}
```