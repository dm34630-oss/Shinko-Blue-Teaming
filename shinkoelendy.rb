#!/usr/bin/env ruby
# frozen_string_literal: true

require 'json'
require 'open3'
require 'resolv'
require 'socket'
require 'fileutils'
require 'ipaddr'
require 'shellwords'
require 'time'
require 'timeout'
require 'rbconfig'

SHINKO_VERSION = '0.2.1'
SHINKO_DATA_DIR = File.join(__dir__, 'data')
SHINKO_BASELINE_FILE = File.join(SHINKO_DATA_DIR, 'baseline.json')

# ANSI Color Palette
C_RESET  = "\e[0m"
C_BOLD   = "\e[1m"
C_RED    = "\e[38;5;203m"
C_GREEN  = "\e[38;5;114m"
C_PURPLE = "\e[38;5;177m"
C_TERRA  = "\e[38;5;173m"
C_MUTED  = "\e[38;5;245m"
C_WHITE  = "\e[97m"

$priv_mode = 'AUTO' # AUTO | MINIMAL | ELEVATE

def clear_screen
  print "\e[2J\e[;H"
end

def root?
  Process.euid.zero?
end

def prompt_input(label)
  print "#{C_BOLD}#{C_TERRA}shinko (#{label}) > #{C_RESET}"
  line = $stdin.gets
  line ? line.strip : 'exit'
end

def pause_for_menu
  print "\n#{C_MUTED}[Press ENTER to return to menu]#{C_RESET}"
  $stdin.gets
end

def run_system_cmd(cmd)
  stdout, stderr, status = Open3.capture3(cmd)
  {
    code: status.exitstatus || 1,
    out: stdout.to_s.strip,
    err: stderr.to_s.strip
  }
end

def command_exists?(binary)
  safe_bin = binary.gsub(/[^a-zA-Z0-9_-]/, '')
  return false if safe_bin.empty?

  res = run_system_cmd("command -v #{safe_bin}")
  res[:code].zero? && !res[:out].empty?
end

def split_host_port(endpoint)
  ep = endpoint.to_s.strip
  if (m = ep.match(/^\[(.+)\]:(\d+)$/))
    return [m[1], m[2].to_i]
  end

  idx = ep.rindex(':')
  if idx
    host = ep[0...idx]
    port = ep[(idx + 1)..-1].to_i
    return [host, port]
  end

  [ep, 0]
end

def private_or_loopback_ip?(ip)
  clean_ip = ip.to_s.delete('[]')
  return true if ['localhost', '127.0.0.1', '::1'].include?(clean_ip)

  begin
    addr = IPAddr.new(clean_ip)
    addr.loopback? || addr.private? || addr.link_local?
  rescue IPAddr::InvalidAddressError
    false
  end
end

def clean_ss_process(proc_raw)
  raw = proc_raw.to_s
  if raw.empty?
    return root? ? 'kernel/unknown' : 'hidden (needs sudo)'
  end

  if (m = raw.match(/\(\("([^"]+)",pid=(\d+)/))
    return "#{m[1]} (pid=#{m[2]})"
  end

  raw
end

def matches_interface_scope?(line, scope)
  return true if scope == 'ALL'

  line.strip.match?(/\A#{Regexp.escape(scope)}(\s|\z)/)
end

def privilege_mode
  $priv_mode || 'AUTO'
end

def set_privilege_mode(mode)
  upper = mode.to_s.strip.upcase
  $priv_mode = upper if %w[AUTO MINIMAL ELEVATE].include?(upper)
end

def privilege_status_label
  if root?
    "#{C_GREEN}ROOT (#{privilege_mode})#{C_RESET}"
  else
    mode_color = privilege_mode == 'MINIMAL' ? C_GREEN : C_TERRA
    "#{C_RED}USER#{C_RESET} #{mode_color}[#{privilege_mode}]#{C_RESET}"
  end
end

def require_elevation_if_needed(module_name, needs_root_for_full)
  return true if root?

  mode = privilege_mode
  if mode == 'MINIMAL'
    puts "#{C_TERRA}[!] Minimal privilege mode active: '#{module_name}' may show limited data without root.#{C_RESET}\n\n"
    return true
  end

  if needs_root_for_full
    puts "#{C_TERRA}[!] '#{module_name}' works best with elevated privileges for full PID/log/firewall visibility.#{C_RESET}"
    if mode == 'ELEVATE'
      ans = prompt_input('elevate with sudo? y/N').downcase
      if %w[y yes].include?(ans)
        puts "#{C_MUTED}Relaunching with sudo...#{C_RESET}"
        exec('sudo', RbConfig.ruby, File.expand_path(__FILE__))
      end
    end
  end

  true
end

def module_privilege_settings(_scope)
  puts "#{C_BOLD}Current Privilege:#{C_RESET} #{root? ? "#{C_GREEN}ROOT (euid 0)#{C_RESET}" : "#{C_TERRA}Non-root user#{C_RESET}"}"
  puts "#{C_BOLD}Current Mode     :#{C_RESET} #{privilege_mode}\n\n"
  puts "  #{C_BOLD}[1]#{C_RESET} AUTO    - Run read-only checks as user, warn when root adds detail"
  puts "  #{C_BOLD}[2]#{C_RESET} MINIMAL - Strictly avoid elevation prompts; show available unprivileged data"
  puts "  #{C_BOLD}[3]#{C_RESET} ELEVATE - Prompt to relaunch via sudo when a check benefits from root\n\n"

  pick = prompt_input('priv mode 1/2/3')
  case pick
  when '1'
    set_privilege_mode('AUTO')
    puts "#{C_GREEN}[+] Privilege mode set to AUTO.#{C_RESET}"
  when '2'
    set_privilege_mode('MINIMAL')
    puts "#{C_GREEN}[+] Privilege mode set to MINIMAL.#{C_RESET}"
  when '3'
    set_privilege_mode('ELEVATE')
    puts "#{C_GREEN}[+] Privilege mode set to ELEVATE.#{C_RESET}"
  else
    puts "#{C_MUTED}No change made.#{C_RESET}"
  end
end

def print_banner(target_iface)
  priv = privilege_status_label

  puts "#{C_BOLD}#{C_PURPLE}"
  puts '   _____ __    _       __        '
  puts '  / ___// /_  (_)___  / /______  '
  puts '  \__ \/ __ \/ / __ \/ //|_/ __ \ '
  puts ' ___/ / / / / / / / / ,_< / /_/ / '
  puts "/____/_/ /_/_/_/ /_/_/|_|\\____/  #{C_TERRA}[シンコウ v#{SHINKO_VERSION}]#{C_RESET}"
  puts "#{C_MUTED}Blue Team Host & Network Defense Toolkit#{C_RESET}"
  puts '─' * 56
  puts " Target Scope : #{C_BOLD}#{C_TERRA}#{target_iface}#{C_RESET}"
  puts " Privilege    : #{priv}"
  puts "#{'─' * 56}\n\n"
end

def module_host_overview(scope)
  hostname = Socket.gethostname
  kernel   = run_system_cmd('uname -r')[:out]
  uptime   = run_system_cmd('uptime -p')[:out]
  uptime   = 'N/A' if uptime.empty?

  puts "#{C_BOLD}Hostname :#{C_RESET} #{hostname}"
  puts "#{C_BOLD}Kernel   :#{C_RESET} #{kernel}"
  puts "#{C_BOLD}Uptime   :#{C_RESET} #{uptime}\n\n"

  puts "#{C_BOLD}#{C_TERRA}[Active Interfaces & IPv4/IPv6 Addresses]#{C_RESET}"
  ip_res = run_system_cmd('ip -brief addr')
  if ip_res[:code].zero? && !ip_res[:out].empty?
    ip_res[:out].each_line do |raw_line|
      line = raw_line.strip
      next unless matches_interface_scope?(line, scope)

      color = line.include?('UP') ? C_GREEN : C_MUTED
      puts "  #{color}#{line}#{C_RESET}"
    end
  else
    puts "  #{C_RED}Unable to query interfaces via `ip`.#{C_RESET}"
  end

  puts "\n#{C_BOLD}#{C_TERRA}[Default Routes]#{C_RESET}"
  route_res = run_system_cmd('ip route show default')
  puts "  #{route_res[:out].empty? ? "#{C_MUTED}No default route found#{C_RESET}" : route_res[:out]}"
end

def module_listening_ports(_scope)
  require_elevation_if_needed('Listening Sockets & PID Audit', true)

  ss_res = run_system_cmd('ss -tulnpH')
  unless ss_res[:code].zero?
    puts "#{C_RED}[!] Failed to run `ss -tulnpH`: #{ss_res[:err]}#{C_RESET}"
    return
  end

  risky_ports = [21, 23, 69, 111, 135, 139, 445, 512, 513, 514, 2375, 3389, 5900]
  lines = ss_res[:out].split("\n").map(&:strip).reject(&:empty?)

  printf "#{C_BOLD}%-6s %-26s %-10s %s#{C_RESET}\n", 'PROTO', 'LOCAL ADDRESS:PORT', 'EXPOSURE', 'PROCESS / PID'
  puts '─' * 78

  lines.each do |line|
    cols = line.split(/\s+/)
    next if cols.length < 5

    proto = cols[0].upcase
    local = cols[4]
    proc_raw = cols[6] || ''

    port = 0
    if (m = local.match(/:(\d+)$/))
      port = m[1].to_i
    end

    is_public = local.start_with?('0.0.0.0:', '*:', '[::]:', ':::')

    if is_public && risky_ports.include?(port)
      row_color = C_RED
      exposure_label = 'WARN!'
    elsif is_public
      row_color = C_TERRA
      exposure_label = 'PUBLIC'
    else
      row_color = C_GREEN
      exposure_label = 'LOCAL'
    end

    proc_clean = clean_ss_process(proc_raw)
    printf "#{row_color}%-6s %-26s %-10s %s#{C_RESET}\n", proto, local, exposure_label, proc_clean
  end
end

def module_outbound_conns(_scope)
  require_elevation_if_needed('Outbound Connection Triage', true)

  ss_res = run_system_cmd('ss -tnpH state established')
  unless ss_res[:code].zero?
    puts "#{C_RED}[!] Failed to query established connections: #{ss_res[:err]}#{C_RESET}"
    return
  end

  lines = ss_res[:out].split("\n").map(&:strip).reject(&:empty?)
  if lines.empty?
    puts "#{C_MUTED}No active established TCP connections found.#{C_RESET}"
    return
  end

  remote_counts = Hash.new(0)
  rows = []

  lines.each do |line|
    cols = line.split(/\s+/)
    next if cols.length < 5

    local = cols[3]
    peer = cols[4]
    proc_name = clean_ss_process(cols[6] || '')
    peer_ip, peer_port = split_host_port(peer)
    clean_ip = peer_ip.delete('[]')
    is_private = private_or_loopback_ip?(clean_ip)

    remote_counts[clean_ip] += 1 if !is_private && !clean_ip.empty?

    rows << {
      local: local,
      peer: peer,
      clean_ip: clean_ip,
      port: peer_port,
      private: is_private,
      process: proc_name
    }
  end

  puts "#{C_BOLD}#{C_TERRA}[Active Established TCP Connections]#{C_RESET}"
  printf "#{C_BOLD}%-24s %-24s %-9s %-22s %s#{C_RESET}\n", 'LOCAL', 'REMOTE', 'SCOPE', 'PROCESS', 'PTR / RDNS'
  puts '─' * 96

  rows.each_with_index do |r, idx|
    if idx >= 35
      puts "#{C_MUTED}... showing first 35 connections (#{rows.length} total)#{C_RESET}"
      break
    end

    scope_tag = r[:private] ? 'LAN/LOOP' : 'EXTERNAL'
    color = r[:private] ? C_GREEN : C_TERRA
    if !r[:private] && remote_counts[r[:clean_ip]] >= 8
      color = C_RED
      scope_tag = 'HIGH-CNT'
    end

    ptr = '-'
    unless r[:private]
      begin
        Timeout.timeout(1.5) do
          resolved = Resolv.getname(r[:clean_ip])
          ptr = resolved if resolved && resolved != r[:clean_ip]
        end
      rescue Resolv::ResolvError, Timeout::Error
        # Keep '-' on lookup miss or timeout
      end
    end

    printf "#{color}%-24s %-24s %-9s %-22s %s#{C_RESET}\n",
           r[:local][0, 24],
           r[:peer][0, 24],
           scope_tag,
           r[:process][0, 22],
           ptr
  end

  top_external = remote_counts.sort_by { |_, cnt| -cnt }.first(5)
  unless top_external.empty?
    puts "\n#{C_BOLD}#{C_TERRA}[Top External Remote IPs]#{C_RESET}"
    top_external.each do |ip, cnt|
      flag = cnt >= 8 ? C_RED : C_GREEN
      puts "  #{flag}#{ip}#{C_RESET} -> #{cnt} active socket(s)"
    end
  end
end

def module_firewall_audit(_scope)
  require_elevation_if_needed('Firewall Ruleset Audit', true)

  found_any = false

  if command_exists?('ufw')
    found_any = true
    puts "#{C_BOLD}#{C_TERRA}[UFW Status]#{C_RESET}"
    ufw = run_system_cmd('ufw status verbose')
    if ufw[:code].zero? && !ufw[:out].empty?
      color = ufw[:out].include?('Status: active') ? C_GREEN : C_RED
      puts "#{color}#{ufw[:out][0, 1400]}#{C_RESET}\n\n"
    else
      puts "#{C_TERRA}#{ufw[:err].empty? ? 'Unable to read UFW status (try sudo).' : ufw[:err]}#{C_RESET}\n\n"
    end
  end

  if command_exists?('nft')
    found_any = true
    puts "#{C_BOLD}#{C_TERRA}[nftables Ruleset Summary]#{C_RESET}"
    nft = run_system_cmd('nft list ruleset')
    if nft[:code].zero?
      if nft[:out].empty?
        puts "#{C_RED}[!] nftables is installed but ruleset is empty.#{C_RESET}\n\n"
      else
        lines = nft[:out].split("\n")
        puts "#{C_GREEN}#{lines.first(45).join("\n")}#{C_RESET}"
        puts "#{C_MUTED}... (#{lines.length} total lines in nft ruleset)#{C_RESET}" if lines.length > 45
        puts "\n"
      end
    else
      puts "#{C_TERRA}#{nft[:err].empty? ? 'Unable to list nftables ruleset (try sudo).' : nft[:err]}#{C_RESET}\n\n"
    end
  end

  if command_exists?('iptables')
    found_any = true
    puts "#{C_BOLD}#{C_TERRA}[iptables Filter Rules (-S)]#{C_RESET}"
    ipt = run_system_cmd('iptables -S')
    if ipt[:code].zero? && !ipt[:out].empty?
      ipt[:out].each_line do |raw_line|
        line = raw_line.strip
        color = if line.include?('ACCEPT') && (line.include?('0.0.0.0/0') || line.include?('-P INPUT ACCEPT'))
                  C_TERRA
                else
                  C_GREEN
                end
        puts "  #{color}#{line}#{C_RESET}"
      end
      puts "\n"
    else
      puts "#{C_TERRA}#{ipt[:err].empty? ? 'Unable to read iptables rules (try sudo).' : ipt[:err]}#{C_RESET}\n\n"
    end
  end

  puts "#{C_RED}[!] No standard firewall CLI (ufw, nft, iptables) detected.#{C_RESET}" unless found_any
end

def module_auth_log_hunt(_scope)
  require_elevation_if_needed('Auth & SSH Brute-Force Hunt', true)

  log_file = ['/var/log/auth.log', '/var/log/secure'].find { |path| File.readable?(path) }
  raw_lines = []
  source_label = ''

  if log_file
    source_label = log_file
    tail_res = run_system_cmd("tail -n 500 #{Shellwords.escape(log_file)}")
    raw_lines = tail_res[:out].split("\n") if tail_res[:code].zero? && !tail_res[:out].empty?
  elsif command_exists?('journalctl')
    source_label = 'journalctl -u ssh -u sshd -n 300'
    j_res = run_system_cmd('journalctl -u ssh -u sshd -n 300 --no-pager')
    raw_lines = j_res[:out].split("\n") if j_res[:code].zero? && !j_res[:out].empty?
  end

  if source_label.empty?
    puts "#{C_RED}[!] No readable auth log found (/var/log/auth.log, /var/log/secure) or journalctl unavailable (try sudo).#{C_RESET}"
    return
  end

  puts "#{C_BOLD}Log Source:#{C_RESET} #{source_label}\n\n"

  fail_pattern = /(Failed password|Invalid user|authentication failure|Connection closed by authenticating user|maximum authentication attempts)/i
  failed_lines = []
  ip_counts = Hash.new(0)

  raw_lines.each do |line|
    next unless line.match?(fail_pattern)

    failed_lines << line
    if (m = line.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/))
      ip_counts[m[1]] += 1
    end
  end

  total_failures = failed_lines.length
  status_color = total_failures.zero? ? C_GREEN : (total_failures >= 15 ? C_RED : C_TERRA)
  puts "#{C_BOLD}Failed Auth / SSH Events (recent window):#{C_RESET} #{status_color}#{total_failures}#{C_RESET}\n\n"

  unless ip_counts.empty?
    puts "#{C_BOLD}#{C_TERRA}[Top Source IPs in Failed Auth Events]#{C_RESET}"
    ip_counts.sort_by { |_, cnt| -cnt }.first(10).each do |ip, count|
      row_color = count >= 10 ? C_RED : C_TERRA
      puts "  #{row_color}#{ip}: #{count} attempt(s)#{C_RESET}"
    end
    puts "\n"
  end

  if failed_lines.empty?
    puts "#{C_GREEN}No recent failed SSH or authentication entries detected.#{C_RESET}"
  else
    puts "#{C_BOLD}#{C_TERRA}[Most Recent Failed Entries]#{C_RESET}"
    failed_lines.last(8).each do |entry|
      puts "  #{C_MUTED}#{entry[0, 120]}#{C_RESET}"
    end
  end
end

def module_arp_neighbors(scope)
  neigh_res = run_system_cmd('ip neigh show')
  unless neigh_res[:code].zero?
    puts "#{C_RED}[!] Failed to query neighbor table: #{neigh_res[:err]}#{C_RESET}"
    return
  end

  lines = neigh_res[:out].split("\n").map(&:strip).reject(&:empty?)
  if lines.empty?
    puts "#{C_MUTED}Neighbor table is currently empty.#{C_RESET}"
    return
  end

  mac_to_ips = Hash.new { |h, k| h[k] = [] }
  parsed = []

  lines.each do |line|
    cols = line.split(/\s+/)
    ip = cols[0] || ''
    dev = ''
    lladdr = 'none'
    state = (cols[-1] || 'UNKNOWN').upcase

    (1...cols.length).each do |i|
      if cols[i] == 'dev' && cols[i + 1]
        dev = cols[i + 1]
      elsif cols[i] == 'lladdr' && cols[i + 1]
        lladdr = cols[i + 1].downcase
      end
    end

    next if scope != 'ALL' && dev != scope

    mac_to_ips[lladdr] << ip if lladdr != 'none'
    parsed << { ip: ip, dev: dev, mac: lladdr, state: state }
  end

  shared_macs = {}
  mac_to_ips.each do |mac, ips|
    uniq_ips = ips.uniq
    shared_macs[mac] = uniq_ips if uniq_ips.length > 1
  end

  printf "#{C_BOLD}%-18s %-10s %-19s %s#{C_RESET}\n", 'IP ADDRESS', 'IFACE', 'MAC ADDRESS', 'STATE'
  puts '─' * 64

  parsed.each do |entry|
    is_dup_mac = shared_macs.key?(entry[:mac])
    is_bad_state = ['FAILED', 'INCOMPLETE'].include?(entry[:state])

    color = if is_dup_mac || is_bad_state
              C_RED
            elsif entry[:state] == 'STALE'
              C_TERRA
            else
              C_GREEN
            end

    state_label = is_dup_mac ? "#{entry[:state]} (MULTI-IP MAC!)" : entry[:state]
    printf "#{color}%-18s %-10s %-19s %s#{C_RESET}\n", entry[:ip], entry[:dev], entry[:mac], state_label
  end
end

def collect_system_snapshot
  interfaces = run_system_cmd('ip -brief addr')[:out].split("\n").map(&:strip).reject(&:empty?).sort
  routes     = run_system_cmd('ip route show')[:out].split("\n").map(&:strip).reject(&:empty?).sort
  neighbors  = run_system_cmd('ip neigh show')[:out].split("\n").map(&:strip).reject(&:empty?).sort
  listeners  = run_system_cmd('ss -tulnH')[:out].split("\n").map(&:strip).reject(&:empty?).sort

  {
    'created_at' => Time.now.iso8601,
    'hostname'   => Socket.gethostname,
    'interfaces' => interfaces,
    'routes'     => routes,
    'neighbors'  => neighbors,
    'listeners'  => listeners
  }
end

def print_section_diff(label, old_items, new_items)
  added = new_items - old_items
  removed = old_items - new_items
  return false if added.empty? && removed.empty?

  puts "#{C_BOLD}#{C_TERRA}[#{label} Changes]#{C_RESET}"
  added.each { |item| puts "  #{C_GREEN}+ #{item}#{C_RESET}" }
  removed.each { |item| puts "  #{C_RED}- #{item}#{C_RESET}" }
  puts "\n"
  true
end

def module_baseline_diff(_scope)
  puts "  #{C_BOLD}[1]#{C_RESET} Save / Overwrite Network Baseline"
  puts "  #{C_BOLD}[2]#{C_RESET} Compare Current State Against Baseline\n\n"
  sub = prompt_input('baseline 1/2')

  case sub
  when '1'
    snap = collect_system_snapshot
    File.write(SHINKO_BASELINE_FILE, "#{JSON.pretty_generate(snap)}\n")
    puts "#{C_GREEN}[+] Baseline saved to #{SHINKO_BASELINE_FILE} (#{snap['created_at']}).#{C_RESET}"
  when '2'
    unless File.readable?(SHINKO_BASELINE_FILE)
      puts "#{C_TERRA}[!] No baseline found yet. Choose option [1] first to save a baseline.#{C_RESET}"
      return
    end

    old = JSON.parse(File.read(SHINKO_BASELINE_FILE))
    current = collect_system_snapshot

    puts "#{C_BOLD}Baseline Taken:#{C_RESET} #{old['created_at'] || 'unknown'}"
    puts "#{C_BOLD}Current Time  :#{C_RESET} #{current['created_at']}\n\n"

    sections = {
      'interfaces' => 'Interfaces',
      'routes'     => 'Routes',
      'neighbors'  => 'ARP Neighbors',
      'listeners'  => 'Listening Sockets'
    }

    has_changes = false
    sections.each do |key, title|
      has_changes = true if print_section_diff(title, old[key] || [], current[key] || [])
    end

    puts "#{C_GREEN}[OK] No drift detected across interfaces, routes, neighbors, or listening sockets.#{C_RESET}" unless has_changes
  else
    puts "#{C_MUTED}Cancelled.#{C_RESET}"
  end
end

FileUtils.mkdir_p(SHINKO_DATA_DIR, mode: 0o750)

clear_screen
print_banner('ALL INTERFACES')

puts "#{C_MUTED}Enter a network interface to focus on (e.g., eth0, wlan0) or press ENTER for ALL:#{C_RESET}"
scope = prompt_input('scope')
scope = 'ALL' if scope.empty?

modules = {
  '1' => { name: 'Host & Network Overview',         fn: method(:module_host_overview) },
  '2' => { name: 'Listening Sockets & PID Audit',   fn: method(:module_listening_ports) },
  '3' => { name: 'Outbound Connection Triage',      fn: method(:module_outbound_conns) },
  '4' => { name: 'Firewall Ruleset Audit',          fn: method(:module_firewall_audit) },
  '5' => { name: 'Auth & SSH Brute-Force Hunt',     fn: method(:module_auth_log_hunt) },
  '6' => { name: 'ARP Table & Rogue Neighbor Scan', fn: method(:module_arp_neighbors) },
  '7' => { name: 'Network Baseline Snapshot/Diff',  fn: method(:module_baseline_diff) }
}

loop do
  clear_screen
  print_banner(scope)

  modules.each do |key, mod|
    status = mod[:fn] ? "#{C_GREEN}●#{C_RESET}" : "#{C_MUTED}○ (planned)#{C_RESET}"
    puts "  #{C_BOLD}#{C_TERRA}[#{key}]#{C_RESET} #{mod[:name]} #{status}"
  end

  puts "\n  #{C_BOLD}#{C_PURPLE}[S]#{C_RESET} Change Target Scope"
  puts "  #{C_BOLD}#{C_PURPLE}[P]#{C_RESET} Privilege Separation Mode (#{privilege_mode})"
  puts "  #{C_BOLD}#{C_RED}[0]#{C_RESET} Exit\n\n"

  choice = prompt_input('menu').downcase

  if %w[0 exit quit].include?(choice)
    puts "#{C_PURPLE}Exiting Shinko. Stay sharp.#{C_RESET}"
    break
  end

  if choice == 's'
    new_scope = prompt_input('new scope / ENTER for ALL')
    cleaned = new_scope.gsub(/[^a-zA-Z0-9._:-]/, '')
    scope = (new_scope.empty? || cleaned.empty?) ? 'ALL' : cleaned
    next
  end

  if choice == 'p'
    clear_screen
    print_banner(scope)
    puts "#{C_BOLD}#{C_PURPLE}=== Privilege Separation & Elevation ===#{C_RESET}\n\n"
    module_privilege_settings(scope)
    pause_for_menu
    next
  end

  unless modules.key?(choice)
    puts "#{C_RED}[!] Invalid option.{$C_RESET}"
    sleep 1
    next
  end

  selected = modules[choice]
  unless selected[:fn]
    puts "#{C_TERRA}[*] Module '#{selected[:name]}' is queued next.#{C_RESET}"
    pause_for_menu
    next
  end

  clear_screen
  print_banner(scope)
  puts "#{C_BOLD}#{C_PURPLE}=== #{selected[:name]} ===#{C_RESET}\n\n"
  selected[:fn].call(scope)
  pause_for_menu
end
