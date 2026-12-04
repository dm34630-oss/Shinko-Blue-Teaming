# Shinko-Blue-Teaming
<img width="1000" height="1000" alt="9b80a096-bb38-40ab-9e1e-206b9965b803" src="https://github.com/user-attachments/assets/47c03534-64a4-4f62-8b67-4a07f9bd802a" />


# Disclaimer
Shinko is an independent open-source, free to use and resell project and is not affiliated with, endorsed by, or associated with Cygames, Inc. or the owners of the racehorse Shinko Windy.

# AI Disclosure
This application was not vibe-coded, but was AI assisted, mainly for bugfixes and optimization purposes. This was partially created with the use of Gemini 3.8 Flash and Gemini 4 Hydrogen. Copilot was briefly used to write the commit notes.

# Intro
Shinko is an open-source, menu-driven Linux blue team toolkit built in PHP CLI for rapid host and network defense triage. Inspired by the interactive simplicity of RED_HAWK by Tuhinshubhra, it gives system admins and defenders fast visibility into local interfaces, active sockets, firewall rules, authentication logs, and network baselines without external dependencies.

# Features
> Zero-dependency terminal menu with optional interface scoping (ALL or a specific interface such as eth0 or wlan0) and privilege status checks.

> Displays system uptime, kernel version, active network interfaces and IP addresses, and default routes.

> Lists listening TCP and UDP sockets, flags publicly bound ports and high-risk services, and maps listeners to processes and PIDs.

> Inspects active established TCP connections, separates local/loopback traffic from external endpoints, checks reverse DNS (PTR) records, and highlights high-connection remote IPs.

> Checks available firewall tooling (ufw, nft, iptables) and surfaces ruleset summaries or permissive configurations.

> Parses /var/log/auth.log, /var/log/secure, or journalctl for failed authentication and SSH events, ranking top source IPs and showing recent entries.

> Inspects ip neigh show entries, flags incomplete or failed neighbor states, and detects MAC addresses shared across multiple IPs.

> Saves a JSON baseline of interfaces, routes, ARP neighbors, and listening sockets to data/baseline.json, then diffs current system state against that baseline.

# Tree-Sitter Queries
Shinko stays zero-dependency for its core CLI checks, but you can optionally use Tree-sitter queries (queries/*.scm) to statically inspect shell scripts in your repository or host environment for risky patterns such as sudo, eval, or chmod 777. You can view the sample query in queries/audit-shell.scm.

# Installation
The most simple installation is as follows

If you have a Kali VM or a device that already has Kali
git clone https://github.com/dm34630-oss/Shinko-Blue-Teaming

cd Shinko-Blue-Teaming

php shinko-elevate.php (for the newest experimental version)

If you want to install it manually, follow the instructions below. 

```bash
sudo apt update && sudo apt install -y php-cli iproute2

> Create the directory and save shinko.php

mkdir -p ~/projects/shinko && cd ~/projects/shinko
nano shinko.php

Paste the script in the editor and save

> Make the script executable

chmod +x shinko.php

> Check the syntax and run the application

php -l shinko.php
sudo ./shinko.php

Running with sudo allows access to all of the commands.

> In order to run the Ruby version

ruby -v
chmod +x shinkowinby.rb
ruby -c shinkowinby.rb    #syntax check (similar to PHP -l)
sudo ./shinkowinby.rb

> If you want to run the two new experimental files, repeat these same steps, but keep the difference in file names on your mind.

> In order to run the Tree-Sitter Query, follow the commands in "bash-commands.sh"

> Verify Tree-sitter is installed

tree-sitter --version

> Run the query against a shell script

tree-sitter query queries/audit-shell.scm path/to/script.sh

> Scan all of the .sh files at once

find . -maxdepth 2 -name '*.sh' -exec tree-sitter query queries/audit-shell.scm {} +
