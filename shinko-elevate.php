#!/usr/bin/env php
<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "Shinko must be run from the command line.\n");
    exit(1);
}

const SHINKO_VERSION = '0.2.1';
const SHINKO_DATA_DIR = __DIR__ . '/data';
const SHINKO_BASELINE_FILE = SHINKO_DATA_DIR . '/baseline.json';
const SHINKO_PRIV_MODE_DEFAULT = 'AUTO'; // AUTO | MINIMAL | ELEVATE

// ANSI Color Palette
$C_RESET  = "\033[0m";
$C_BOLD   = "\033[1m";
$C_RED    = "\033[38;5;203m";
$C_GREEN  = "\033[38;5;114m";
$C_PURPLE = "\033[38;5;177m";
$C_TERRA  = "\033[38;5;173m";
$C_MUTED  = "\033[38;5;245m";
$C_WHITE  = "\033[97m";

$PRIV_MODE = SHINKO_PRIV_MODE_DEFAULT;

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

function commandExists(string $binary): bool
{
    $safeBin = preg_replace('/[^a-zA-Z0-9_-]/', '', $binary);
    if ($safeBin === '') {
        return false;
    }
    $res = runSystemCmd("command -v {$safeBin}");
    return $res['code'] === 0 && $res['out'] !== '';
}

function splitHostPort(string $endpoint): array
{
    $endpoint = trim($endpoint);
    if (preg_match('/^\[(.+)\]:(\d+)$/', $endpoint, $m)) {
        return [$m[1], (int)$m[2]];
    }
    $lastColon = strrpos($endpoint, ':');
    if ($lastColon !== false) {
        $host = substr($endpoint, 0, $lastColon);
        $port = (int)substr($endpoint, $lastColon + 1);
        return [$host, $port];
    }
    return [$endpoint, 0];
}

function isPrivateOrLoopbackIp(string $ip): bool
{
    $cleanIp = trim($ip, '[]');
    if ($cleanIp === 'localhost' || $cleanIp === '127.0.0.1' || $cleanIp === '::1') {
        return true;
    }
    if (filter_var($cleanIp, FILTER_VALIDATE_IP)) {
        $isPublic = filter_var(
            $cleanIp,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        );
        return $isPublic === false;
    }
    return false;
}

function cleanSsProcess(string $procRaw): string
{
    if ($procRaw === '') {
        return isRoot() ? 'kernel/unknown' : 'hidden (needs sudo)';
    }
    if (preg_match('/\(\("([^"]+)",pid=(\d+)/', $procRaw, $pm)) {
        return "{$pm[1]} (pid={$pm[2]})";
    }
    return $procRaw;
}

function matchesInterfaceScope(string $line, string $scope): bool
{
    if ($scope === 'ALL') {
        return true;
    }
    return (bool)preg_match('/^' . preg_quote($scope, '/') . '(\s|$)/', trim($line));
}

function getPrivilegeMode(): string
{
    global $PRIV_MODE;
    return $PRIV_MODE ?? SHINKO_PRIV_MODE_DEFAULT;
}

function setPrivilegeMode(string $mode): void
{
    global $PRIV_MODE;
    $valid = ['AUTO', 'MINIMAL', 'ELEVATE'];
    $upper = strtoupper(trim($mode));
    if (in_array($upper, $valid, true)) {
        $PRIV_MODE = $upper;
    }
}

function getPrivilegeStatusLabel(): string
{
    global $C_GREEN, $C_RED, $C_TERRA, $C_RESET;
    $mode = getPrivilegeMode();
    if (isRoot()) {
        return "{$C_GREEN}ROOT ({$mode}){$C_RESET}";
    }
    $modeColor = $mode === 'MINIMAL' ? $C_GREEN : $C_TERRA;
    return "{$C_RED}USER{$C_RESET} {$modeColor}[{$mode}]{$C_RESET}";
}

function requireElevationIfNeeded(string $moduleName, bool $needsRootForFull): bool
{
    global $C_TERRA, $C_RED, $C_GREEN, $C_MUTED, $C_RESET;

    if (isRoot()) {
        return true;
    }

    $mode = getPrivilegeMode();
    if ($mode === 'MINIMAL') {
        echo "{$C_TERRA}[!] Minimal privilege mode active: '{$moduleName}' may show limited data without root.{$C_RESET}\n\n";
        return true;
    }

    if ($needsRootForFull) {
        echo "{$C_TERRA}[!] '{$moduleName}' works best with elevated privileges for full PID/log/firewall visibility.{$C_RESET}\n";
        if ($mode === 'ELEVATE') {
            $ans = strtolower(promptInput('elevate with sudo? y/N'));
            if ($ans === 'y' || $ans === 'yes') {
                $cmd = 'sudo ' . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__);
                echo "{$C_MUTED}Launching elevated session...{$C_RESET}\n";
                if (function_exists('pcntl_exec')) {
                    pcntl_exec('/usr/bin/env', ['sudo', PHP_BINARY, __FILE__]);
                }
                $res = runSystemCmd($cmd);
                if ($res['code'] === 0) {
                    echo "{$C_GREEN}{$res['out']}{$C_RESET}\n";
                    exit(0);
                }
                echo "{$C_RED}[!] Elevation failed or was cancelled. Continuing in user mode.{$C_RESET}\n\n";
            }
        }
    }

    return true;
}

function modulePrivilegeSettings(string $scope = 'ALL'): void
{
    global $C_BOLD, $C_TERRA, $C_GREEN, $C_MUTED, $C_RESET;

    echo "{$C_BOLD}Current Privilege:{$C_RESET} " . (isRoot() ? "{$C_GREEN}ROOT (uid 0){$C_RESET}" : "{$C_TERRA}Non-root user{$C_RESET}") . "\n";
    echo "{$C_BOLD}Current Mode     :{$C_RESET} " . getPrivilegeMode() . "\n\n";
    echo "  {$C_BOLD}[1]{$C_RESET} AUTO    - Run read-only checks as user, warn when root adds detail\n";
    echo "  {$C_BOLD}[2]{$C_RESET} MINIMAL - Strictly avoid elevation prompts; show available unprivileged data\n";
    echo "  {$C_BOLD}[3]{$C_RESET} ELEVATE - Prompt to relaunch via sudo when a check benefits from root\n\n";

    $pick = promptInput('priv mode 1/2/3');
    if ($pick === '1') {
        setPrivilegeMode('AUTO');
        echo "{$C_GREEN}[+] Privilege mode set to AUTO.{$C_RESET}\n";
    } elseif ($pick === '2') {
        setPrivilegeMode('MINIMAL');
        echo "{$C_GREEN}[+] Privilege mode set to MINIMAL.{$C_RESET}\n";
    } elseif ($pick === '3') {
        setPrivilegeMode('ELEVATE');
        echo "{$C_GREEN}[+] Privilege mode set to ELEVATE.{$C_RESET}\n";
    } else {
        echo "{$C_MUTED}No change made.{$C_RESET}\n";
    }
}

function printBanner(string $targetIface): void
{
    global $C_PURPLE, $C_TERRA, $C_MUTED, $C_BOLD, $C_RESET;

    $priv = getPrivilegeStatusLabel();

    echo "{$C_BOLD}{$C_PURPLE}";
    echo "   _____ __           __        \n";
    echo "  / ___// /_  (_)___  / /______  \n";
    echo "  \\__ \\/ __ \\/ / __ \\/ //_/ __ \\ \n";
    echo " ___/ / / / / / / / / ,_<| / /_/ / \n";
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
            if (!matchesInterfaceScope($line, $scope)) {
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

function moduleListeningPorts(string $scope = 'ALL'): void
{
    global $C_BOLD, $C_RED, $C_TERRA, $C_GREEN, $C_WHITE, $C_RESET;

    requireElevationIfNeeded('Listening Sockets & PID Audit', true);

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
        $procRaw = $cols[6] ?? '';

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

        $procClean = cleanSsProcess($procRaw);

        printf(
            "{$rowColor}%-6s %-26s %-10s %s{$C_RESET}\n",
            $proto,
            $local,
            $exposureLabel,
            $procClean
        );
    }
}

function moduleOutboundConns(string $scope = 'ALL'): void
{
    global $C_BOLD, $C_RED, $C_TERRA, $C_GREEN, $C_MUTED, $C_RESET;

    requireElevationIfNeeded('Outbound Connection Triage', true);

    $ssRes = runSystemCmd('ss -tnpH state established');
    if ($ssRes['code'] !== 0) {
        echo "{$C_RED}[!] Failed to query established connections: {$ssRes['err']}{$C_RESET}\n";
        return;
    }

    $lines = array_filter(explode("\n", $ssRes['out']));
    if (empty($lines)) {
        echo "{$C_MUTED}No active established TCP connections found.{$C_RESET}\n";
        return;
    }

    $remoteCounts = [];
    $rows = [];

    foreach ($lines as $line) {
        $cols = preg_split('/\s+/', trim($line));
        if (count($cols) < 5) {
            continue;
        }
        $local  = $cols[3];
        $peer   = $cols[4];
        $proc   = cleanSsProcess($cols[6] ?? '');
        [$peerIp, $peerPort] = splitHostPort($peer);
        $cleanIp = trim($peerIp, '[]');
        $isPrivate = isPrivateOrLoopbackIp($cleanIp);

        if (!$isPrivate && $cleanIp !== '') {
            $remoteCounts[$cleanIp] = ($remoteCounts[$cleanIp] ?? 0) + 1;
        }

        $rows[] = [
            'local'     => $local,
            'peer'      => $peer,
            'clean_ip'  => $cleanIp,
            'port'      => $peerPort,
            'private'   => $isPrivate,
            'process'   => $proc,
        ];
    }

    echo "{$C_BOLD}{$C_TERRA}[Active Established TCP Connections]{$C_RESET}\n";
    printf(
        "{$C_BOLD}%-24s %-24s %-9s %-22s %s{$C_RESET}\n",
        'LOCAL',
        'REMOTE',
        'SCOPE',
        'PROCESS',
        'PTR / RDNS'
    );
    echo str_repeat('─', 96) . "\n";

    $shown = 0;
    foreach ($rows as $r) {
        if ($shown >= 35) {
            echo "{$C_MUTED}... showing first 35 connections (" . count($rows) . " total){$C_RESET}\n";
            break;
        }
        $shown++;

        $scopeTag = $r['private'] ? 'LAN/LOOP' : 'EXTERNAL';
        $color    = $r['private'] ? $C_GREEN : $C_TERRA;
        if (!$r['private'] && ($remoteCounts[$r['clean_ip']] ?? 0) >= 8) {
            $color = $C_RED;
            $scopeTag = 'HIGH-CNT';
        }

        $ptr = '-';
        if (!$r['private'] && filter_var($r['clean_ip'], FILTER_VALIDATE_IP)) {
            $resolved = @gethostbyaddr($r['clean_ip']);
            if ($resolved && $resolved !== $r['clean_ip']) {
                $ptr = $resolved;
            }
        }

        printf(
            "{$color}%-24s %-24s %-9s %-22s %s{$C_RESET}\n",
            substr($r['local'], 0, 24),
            substr($r['peer'], 0, 24),
            $scopeTag,
            substr($r['process'], 0, 22),
            $ptr
        );
    }

    arsort($remoteCounts);
    $topExternal = array_slice($remoteCounts, 0, 5, true);
    if (!empty($topExternal)) {
        echo "\n{$C_BOLD}{$C_TERRA}[Top External Remote IPs]{$C_RESET}\n";
        foreach ($topExternal as $ip => $cnt) {
            $flag = $cnt >= 8 ? $C_RED : $C_GREEN;
            echo "  {$flag}{$ip}{$C_RESET} -> {$cnt} active socket(s)\n";
        }
    }
}

function moduleFirewallAudit(string $scope = 'ALL'): void
{
    global $C_BOLD, $C_RED, $C_TERRA, $C_GREEN, $C_MUTED, $C_RESET;

    requireElevationIfNeeded('Firewall Ruleset Audit', true);

    $foundAny = false;

    if (commandExists('ufw')) {
        $foundAny = true;
        echo "{$C_BOLD}{$C_TERRA}[UFW Status]{$C_RESET}\n";
        $ufw = runSystemCmd('ufw status verbose');
        if ($ufw['code'] === 0 && $ufw['out'] !== '') {
            $color = str_contains($ufw['out'], 'Status: active') ? $C_GREEN : $C_RED;
            echo "{$color}" . substr($ufw['out'], 0, 1400) . "{$C_RESET}\n\n";
        } else {
            echo "{$C_TERRA}" . ($ufw['err'] ?: 'Unable to read UFW status (try sudo).') . "{$C_RESET}\n\n";
        }
    }

    if (commandExists('nft')) {
        $foundAny = true;
        echo "{$C_BOLD}{$C_TERRA}[nftables Ruleset Summary]{$C_RESET}\n";
        $nft = runSystemCmd('nft list ruleset');
        if ($nft['code'] === 0) {
            if ($nft['out'] === '') {
                echo "{$C_RED}[!] nftables is installed but ruleset is empty.{$C_RESET}\n\n";
            } else {
                $lines = explode("\n", $nft['out']);
                $preview = implode("\n", array_slice($lines, 0, 45));
                echo "{$C_GREEN}{$preview}{$C_RESET}\n";
                if (count($lines) > 45) {
                    echo "{$C_MUTED}... (" . count($lines) . " total lines in nft ruleset){$C_RESET}\n";
                }
                echo "\n";
            }
        } else {
            echo "{$C_TERRA}" . ($nft['err'] ?: 'Unable to list nftables ruleset (try sudo).') . "{$C_RESET}\n\n";
        }
    }

    if (commandExists('iptables')) {
        $foundAny = true;
        echo "{$C_BOLD}{$C_TERRA}[iptables Filter Rules (-S)]{$C_RESET}\n";
        $ipt = runSystemCmd('iptables -S');
        if ($ipt['code'] === 0 && $ipt['out'] !== '') {
            foreach (explode("\n", $ipt['out']) as $line) {
                $color = str_contains($line, 'ACCEPT') && (str_contains($line, '0.0.0.0/0') || str_contains($line, '-P INPUT ACCEPT'))
                    ? $C_TERRA
                    : $C_GREEN;
                echo "  {$color}{$line}{$C_RESET}\n";
            }
            echo "\n";
        } else {
            echo "{$C_TERRA}" . ($ipt['err'] ?: 'Unable to read iptables rules (try sudo).') . "{$C_RESET}\n\n";
        }
    }

    if (!$foundAny) {
        echo "{$C_RED}[!] No standard firewall CLI (ufw, nft, iptables) detected.{$C_RESET}\n";
    }
}

function moduleAuthLogHunt(string $scope = 'ALL'): void
{
    global $C_BOLD, $C_RED, $C_TERRA, $C_GREEN, $C_MUTED, $C_RESET;

    requireElevationIfNeeded('Auth & SSH Brute-Force Hunt', true);

    $logFile = null;
    foreach (['/var/log/auth.log', '/var/log/secure'] as $candidate) {
        if (is_readable($candidate)) {
            $logFile = $candidate;
            break;
        }
    }

    $rawLines = [];
    $sourceLabel = '';

    if ($logFile !== null) {
        $sourceLabel = $logFile;
        $tailRes = runSystemCmd("tail -n 500 " . escapeshellarg($logFile));
        if ($tailRes['code'] === 0 && $tailRes['out'] !== '') {
            $rawLines = explode("\n", $tailRes['out']);
        }
    } elseif (commandExists('journalctl')) {
        $sourceLabel = 'journalctl -u ssh -u sshd -n 300';
        $jRes = runSystemCmd('journalctl -u ssh -u sshd -n 300 --no-pager');
        if ($jRes['code'] === 0 && $jRes['out'] !== '') {
            $rawLines = explode("\n", $jRes['out']);
        }
    }

    if ($sourceLabel === '') {
        echo "{$C_RED}[!] No readable auth log found (/var/log/auth.log, /var/log/secure) or journalctl unavailable (try sudo).{$C_RESET}\n";
        return;
    }

    echo "{$C_BOLD}Log Source:{$C_RESET} {$sourceLabel}\n\n";

    $failPattern = '/(Failed password|Invalid user|authentication failure|Connection closed by authenticating user|maximum authentication attempts)/i';
    $failedLines = [];
    $ipCounts = [];

    foreach ($rawLines as $line) {
        if (!preg_match($failPattern, $line)) {
            continue;
        }
        $failedLines[] = $line;
        if (preg_match('/\b(\d{1,3}(?:\.\d{1,3}){3})\b/', $line, $m)) {
            $ip = $m[1];
            $ipCounts[$ip] = ($ipCounts[$ip] ?? 0) + 1;
        }
    }

    $totalFailures = count($failedLines);
    $statusColor = $totalFailures === 0 ? $C_GREEN : ($totalFailures >= 15 ? $C_RED : $C_TERRA);
    echo "{$C_BOLD}Failed Auth / SSH Events (recent window):{$C_RESET} {$statusColor}{$totalFailures}{$C_RESET}\n\n";

    if (!empty($ipCounts)) {
        arsort($ipCounts);
        echo "{$C_BOLD}{$C_TERRA}[Top Source IPs in Failed Auth Events]{$C_RESET}\n";
        foreach (array_slice($ipCounts, 0, 10, true) as $ip => $count) {
            $rowColor = $count >= 10 ? $C_RED : $C_TERRA;
            echo "  {$rowColor}{$ip}: {$count} attempt(s){$C_RESET}\n";
        }
        echo "\n";
    }

    if (!empty($failedLines)) {
        echo "{$C_BOLD}{$C_TERRA}[Most Recent Failed Entries]{$C_RESET}\n";
        foreach (array_slice($failedLines, -8) as $entry) {
            echo "  {$C_MUTED}" . substr($entry, 0, 120) . "{$C_RESET}\n";
        }
    } else {
        echo "{$C_GREEN}No recent failed SSH or authentication entries detected.{$C_RESET}\n";
    }
}

function moduleArpNeighbors(string $scope): void
{
    global $C_BOLD, $C_RED, $C_TERRA, $C_GREEN, $C_MUTED, $C_RESET;

    $neighRes = runSystemCmd('ip neigh show');
    if ($neighRes['code'] !== 0) {
        echo "{$C_RED}[!] Failed to query neighbor table: {$neighRes['err']}{$C_RESET}\n";
        return;
    }

    $lines = array_filter(explode("\n", $neighRes['out']));
    if (empty($lines)) {
        echo "{$C_MUTED}Neighbor table is currently empty.{$C_RESET}\n";
        return;
    }

    $macToIps = [];
    $parsed = [];

    foreach ($lines as $line) {
        $cols = preg_split('/\s+/', trim($line));
        $ip   = $cols[0] ?? '';
        $dev  = '';
        $lladdr = 'none';
        $state  = $cols[count($cols) - 1] ?? 'UNKNOWN';

        for ($i = 1; $i < count($cols); $i++) {
            if ($cols[$i] === 'dev' && isset($cols[$i + 1])) {
                $dev = $cols[$i + 1];
            } elseif ($cols[$i] === 'lladdr' && isset($cols[$i + 1])) {
                $lladdr = strtolower($cols[$i + 1]);
            }
        }

        if ($scope !== 'ALL' && $dev !== $scope) {
            continue;
        }

        if ($lladdr !== 'none') {
            $macToIps[$lladdr][] = $ip;
        }

        $parsed[] = [
            'ip'     => $ip,
            'dev'    => $dev,
            'mac'    => $lladdr,
            'state'  => strtoupper($state),
        ];
    }

    $sharedMacs = [];
    foreach ($macToIps as $mac => $ips) {
        $uniqueIps = array_unique($ips);
        if (count($uniqueIps) > 1) {
            $sharedMacs[$mac] = $uniqueIps;
        }
    }

    printf(
        "{$C_BOLD}%-18s %-10s %-19s %s{$C_RESET}\n",
        'IP ADDRESS',
        'IFACE',
        'MAC ADDRESS',
        'STATE'
    );
    echo str_repeat('─', 64) . "\n";

    foreach ($parsed as $entry) {
        $isDupMac = isset($sharedMacs[$entry['mac']]);
        $isBadState = in_array($entry['state'], ['FAILED', 'INCOMPLETE'], true);

        $color = $C_GREEN;
        if ($isDupMac || $isBadState) {
            $color = $C_RED;
        } elseif ($entry['state'] === 'STALE') {
            $color = $C_TERRA;
        }

        $stateLabel = $isDupMac ? "{$entry['state']} (MULTI-IP MAC!)" : $entry['state'];

        printf(
            "{$color}%-18s %-10s %-19s %s{$C_RESET}\n",
            $entry['ip'],
            $entry['dev'],
            $entry['mac'],
            $stateLabel
        );
    }
}

function collectSystemSnapshot(): array
{
    $interfaces = array_values(array_filter(explode("\n", runSystemCmd('ip -brief addr')['out'])));
    $routes     = array_values(array_filter(explode("\n", runSystemCmd('ip route show')['out'])));
    $neighbors  = array_values(array_filter(explode("\n", runSystemCmd('ip neigh show')['out'])));
    $listeners  = array_values(array_filter(explode("\n", runSystemCmd('ss -tulnH')['out'])));

    sort($interfaces);
    sort($routes);
    sort($neighbors);
    sort($listeners);

    return [
        'created_at' => date('c'),
        'hostname'   => gethostname() ?: 'unknown',
        'interfaces' => $interfaces,
        'routes'     => $routes,
        'neighbors'  => $neighbors,
        'listeners'  => $listeners,
    ];
}

function printSectionDiff(string $label, array $oldItems, array $newItems): bool
{
    global $C_BOLD, $C_TERRA, $C_RED, $C_GREEN, $C_RESET;

    $added   = array_values(array_diff($newItems, $oldItems));
    $removed = array_values(array_diff($oldItems, $newItems));

    if (empty($added) && empty($removed)) {
        return false;
    }

    echo "{$C_BOLD}{$C_TERRA}[{$label} Changes]{$C_RESET}\n";
    foreach ($added as $item) {
        echo "  {$C_GREEN}+ {$item}{$C_RESET}\n";
    }
    foreach ($removed as $item) {
        echo "  {$C_RED}- {$item}{$C_RESET}\n";
    }
    echo "\n";
    return true;
}

function moduleBaselineDiff(string $scope = 'ALL'): void
{
    global $C_BOLD, $C_TERRA, $C_GREEN, $C_MUTED, $C_RED, $C_RESET;

    echo "  {$C_BOLD}[1]{$C_RESET} Save / Overwrite Network Baseline\n";
    echo "  {$C_BOLD}[2]{$C_RESET} Compare Current State Against Baseline\n\n";
    $sub = promptInput('baseline 1/2');

    if ($sub === '1') {
        $snap = collectSystemSnapshot();
        $json = json_encode($snap, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        if ($json === false || file_put_contents(SHINKO_BASELINE_FILE, $json . "\n") === false) {
            echo "{$C_RED}[!] Failed to write baseline file to " . SHINKO_BASELINE_FILE . "{$C_RESET}\n";
            return;
        }
        echo "{$C_GREEN}[+] Baseline saved to " . SHINKO_BASELINE_FILE . " ({$snap['created_at']}).{$C_RESET}\n";
        return;
    }

    if ($sub === '2') {
        if (!is_readable(SHINKO_BASELINE_FILE)) {
            echo "{$C_TERRA}[!] No baseline found yet. Choose option [1] first to save a baseline.{$C_RESET}\n";
            return;
        }

        $old = json_decode((string)file_get_contents(SHINKO_BASELINE_FILE), true);
        if (!is_array($old)) {
            echo "{$C_RED}[!] Existing baseline file is corrupted or unreadable.{$C_RESET}\n";
            return;
        }

        $current = collectSystemSnapshot();
        echo "{$C_BOLD}Baseline Taken:{$C_RESET} " . ($old['created_at'] ?? 'unknown') . "\n";
        echo "{$C_BOLD}Current Time  :{$C_RESET} {$current['created_at']}\n\n";

        $hasChanges = false;
        foreach (['interfaces' => 'Interfaces', 'routes' => 'Routes', 'neighbors' => 'ARP Neighbors', 'listeners' => 'Listening Sockets'] as $key => $title) {
            if (printSectionDiff($title, $old[$key] ?? [], $current[$key] ?? [])) {
                $hasChanges = true;
            }
        }

        if (!$hasChanges) {
            echo "{$C_GREEN}[OK] No drift detected across interfaces, routes, neighbors, or listening sockets.{$C_RESET}\n";
        }
        return;
    }

    echo "{$C_MUTED}Cancelled.{$C_RESET}\n";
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
    '1' => ['name' => 'Host & Network Overview',         'fn' => 'moduleHostOverview'],
    '2' => ['name' => 'Listening Sockets & PID Audit',   'fn' => 'moduleListeningPorts'],
    '3' => ['name' => 'Outbound Connection Triage',      'fn' => 'moduleOutboundConns'],
    '4' => ['name' => 'Firewall Ruleset Audit',          'fn' => 'moduleFirewallAudit'],
    '5' => ['name' => 'Auth & SSH Brute-Force Hunt',     'fn' => 'moduleAuthLogHunt'],
    '6' => ['name' => 'ARP Table & Rogue Neighbor Scan', 'fn' => 'moduleArpNeighbors'],
    '7' => ['name' => 'Network Baseline Snapshot/Diff',  'fn' => 'moduleBaselineDiff'],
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
    echo "  {$C_BOLD}{$C_PURPLE}[P]{$C_RESET} Privilege Separation Mode (" . getPrivilegeMode() . ")\n";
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

    if ($choice === 'p') {
        clearScreen();
        printBanner($scope);
        echo "{$C_BOLD}{$C_PURPLE}=== Privilege Separation & Elevation ==={$C_RESET}\n\n";
        modulePrivilegeSettings($scope);
        pauseForMenu();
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
