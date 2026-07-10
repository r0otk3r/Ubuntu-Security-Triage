<img width="1672" height="941" alt="ubuntu" src="https://github.com/user-attachments/assets/d2b17f95-0e70-45a8-b766-745d1259d98f" />


# 🛡️ Ubuntu Server Defensive Security Toolkit

Comprehensive **Blue Team triage and incident response collection script** for Ubuntu Server systems.  
Collects extensive **system, network, user, service, filesystem, and security configuration data** to aid in threat hunting and post-incident forensics.

---

## 📖 Overview

The **Ubuntu Server Defensive Security Toolkit** automates the collection of key data used for defensive analysis and threat triage.  
It provides clear visibility into the system state — users, processes, network connections, logs, services, and security settings — allowing investigators to quickly assess compromise indicators.

**Created:** © 2025  
**Author:** Security Analyst  
**Tested On:** Ubuntu 20.04 / 22.04 LTS  

---

## ⚙️ Features

✅ Collects:
- **System Info** (hostname, kernel, uptime, memory, CPU, disk usage)  
- **User Accounts** (sudoers, SSH keys, password policies, recent logins)  
- **Processes** (top CPU/memory, tree, open files)  
- **Network Data** (interfaces, routing, ARP, DNS, connections, iptables, UFW)  
- **Services** (systemd, cron jobs, failed units)  
- **Packages** (dpkg, APT, Snap, sources)  
- **Filesystem & Suspicious Files** (SUID/SGID, temp files, world writable)  
- **Logs** (auth, syslog, failed/success logins)  
- **Security Config** (SSH, PAM, SELinux/AppArmor, Auditd)  
- **Kernel Hardening** (sysctl, ASLR, loaded modules)  
- **Optional Malware Scans** (`chkrootkit`, `rkhunter`, `lynis`)  

✅ Generates:
- **Organized timestamped directory**  
- **Full logs + structured output folders**  
- **Summary triage report (`triage_summary.txt`)**  

---

## 🚀 Usage

```bash
sudo ./ubuntu_security_triage.sh [OPTIONS]
```
### Options

| Option                | Description                                                          |
| --------------------- | -------------------------------------------------------------------- |
| `-d, --directory DIR` | Specify output directory (default: `./security_triage_<timestamp>/`) |
| `--no-hashes`         | Skip file hash calculations                                          |
| `-q, --quick`         | Quick mode (skip long operations like malware scans)                 |
| `--pcap`              | Capture 10-second network packet capture (`tcpdump` required)        |
| `-h, --help`          | Show help message and exit                                           |

## 📂 Output Structure

Example Output Folder:
```pgsql

security_triage_20251025_144422/
├── system_info.txt
├── user_accounts.txt
├── packages.txt
├── services.txt
├── kernel_hardening.txt
├── malware_scan.txt
├── triage_summary.txt
├── processes/
│   ├── processes.txt
│   ├── top_cpu.txt
│   ├── top_memory.txt
│   ├── process_tree.txt
│   └── open_files.txt
├── network/
│   ├── network_overview.txt
│   ├── listening_ports.txt
│   ├── active_connections.txt
│   ├── iptables_rules.txt
│   └── network_capture.pcap (if enabled)
├── files/
│   ├── filesystem.txt
│   ├── suid_sgid_files.txt
│   ├── suspicious_tmp_files.txt
│   ├── world_writable.txt
│   └── important_binaries_hashes.txt
├── logs/
│   ├── log_analysis.txt
│   ├── failed_logins.txt
│   ├── successful_logins.txt
│   ├── ssh_logins.txt
│   └── syslog_copy.txt
├── services/
│   ├── service_details.txt
│   └── cron_jobs.txt
├── security/
│   ├── security_config.txt
│   ├── auditd_info.txt
│   └── security_modules.txt
└── execution.log
```
### 🔍 Example Commands
Run Full Collection
```bash
sudo ./ubuntu_security_triage.sh
```
#### Quick Mode (Skip Malware Scans)
```bash
sudo ./ubuntu_security_triage.sh --quick
```
#### Capture Network Packets (10s)
```bash
sudo ./ubuntu_security_triage.sh --pcap
```
### Custom Output Directory
```bash
sudo ./ubuntu_security_triage.sh -d /opt/triage_reports
```
## 🧰 Dependencies

#### Required Tools:
```bash
awk, grep, sed, cut, find, stat, lsof, netstat or ss, ps, ip
```
### Optional (for full capability):
```bash
tcpdump, auditctl, aide, chkrootkit, rkhunter, lynis
```
#### To install optional tools:
```bash
sudo apt install tcpdump auditd aide chkrootkit rkhunter lynis -y
```
## ⚠️ Notes & Recommendations

- Run as root to ensure full data access.

- Default output directory: ./security_triage_<timestamp>/

- Logs are saved to execution.log inside the output folder.

- Use Quick Mode if time or resources are limited.

- For network isolation, run with --no-hashes to avoid heavy disk operations.

- Generated data may include sensitive configuration details — handle securely.

---

## 📑 Example Summary Report

Excerpt from triage_summary.txt:
```markdown
UBUNTU SERVER SECURITY TRIAGE SUMMARY
=====================================

Generated: 2025-10-25 14:44:22
Hostname: ubuntu-server
Kernel: 5.15.0-124-generic

COLLECTION SUMMARY:
-------------------
- System Information: Collected
- Network Information: Collected
- Security Configuration: Collected
- Malware Scans: Completed

IMMEDIATE ACTIONS:
------------------
1. Review suspicious files in /tmp and /var/tmp
2. Check for unauthorized SUID/SGID files
3. Verify unknown network connections
4. Audit SSH keys and sudo access
```
## 📘 License

This toolkit is released under the MIT License.
Use responsibly for authorized system defense and forensic analysis.



## Official Channels

- [Telegram @r0otk3r](https://t.me/r0otk3r)
- [X @r0otk3r](https://x.com/r0otk3r)
