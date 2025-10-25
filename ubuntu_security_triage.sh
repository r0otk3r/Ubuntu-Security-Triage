#!/bin/bash

# Ubuntu Server Defensive Security Toolkit
# ----------------------------------------
# Collects key system, account, network, and security information for blue team triage
#
# Created: (c) 2025
# Author: Security Analyst
#
# Usage: sudo ./ubuntu_security_triage.sh [OPTIONS]
# Output Folder: ./security_triage_<timestamp>/

set -euo pipefail

# Get script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_NAME="$(basename "${BASH_SOURCE[0]}")"

# Script Configuration
TIMESTAMP=$(date '+%Y%m%d_%H%M%S')
OUTDIR="$SCRIPT_DIR/security_triage_$TIMESTAMP"
INCLUDE_HASHES=true
QUICK_MODE=false
COLLECT_PCAP=false
MAX_LOG_SIZE=1000

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Parse command line arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        -d|--directory)
            OUTDIR="$2"
            shift 2
            ;;
        --no-hashes)
            INCLUDE_HASHES=false
            shift
            ;;
        -q|--quick)
            QUICK_MODE=true
            shift
            ;;
        --pcap)
            COLLECT_PCAP=true
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [OPTIONS]"
            echo "Options:"
            echo "  -d, --directory DIR    Output directory (default: ./security_triage_TIMESTAMP/)"
            echo "  --no-hashes           Skip file hash calculations"
            echo "  -q, --quick           Quick mode (skip intensive operations)"
            echo "  --pcap                Capture network traffic (requires tcpdump)"
            echo "  -h, --help            Show this help message"
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

# Logging function
log() {
    local level=$1
    shift
    local message=$@
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    
    case $level in
        "ERROR") color=$RED ;;
        "SUCCESS") color=$GREEN ;;
        "WARNING") color=$YELLOW ;;
        "INFO") color=$BLUE ;;
        *) color=$NC ;;
    esac
    
    echo -e "${color}[$timestamp] [$level] $message${NC}"
    echo "[$timestamp] [$level] $message" >> "$OUTDIR/execution.log"
}

# Check if running as root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        log "ERROR" "This script must be run as root"
        exit 1
    fi
}

# Initialize output directory
init_directory() {
    log "INFO" "Initializing output directory: $OUTDIR"
    
    if [[ ! -d "$OUTDIR" ]]; then
        mkdir -p "$OUTDIR"
        if [[ $? -ne 0 ]]; then
            log "ERROR" "Failed to create output directory: $OUTDIR"
            exit 1
        fi
    fi
    
    # Create all subdirectories at once
    mkdir -p "$OUTDIR/processes" \
             "$OUTDIR/network" \
             "$OUTDIR/files" \
             "$OUTDIR/logs" \
             "$OUTDIR/services" \
             "$OUTDIR/packages" \
             "$OUTDIR/security"
    
    log "SUCCESS" "Output directory and all subdirectories initialized"
}

# Check required tools
check_dependencies() {
    log "INFO" "Checking required dependencies"
    
    local required_tools=("awk" "grep" "sed" "cut" "find" "stat" "lsof" "netstat" "ps")
    local missing_tools=()
    
    for tool in "${required_tools[@]}"; do
        if ! command -v "$tool" &> /dev/null; then
            missing_tools+=("$tool")
        fi
    done
    
    if [[ ${#missing_tools[@]} -gt 0 ]]; then
        log "ERROR" "Missing required tools: ${missing_tools[*]}"
        exit 1
    fi
    
    # Optional tools
    local optional_tools=("tcpdump" "auditctl" "aide" "chkrootkit" "rkhunter" "lynis")
    for tool in "${optional_tools[@]}"; do
        if ! command -v "$tool" &> /dev/null; then
            log "WARNING" "Optional tool not found: $tool"
        fi
    done
    
    log "SUCCESS" "Dependency check completed"
}

# 1. System Information
collect_system_info() {
    log "INFO" "Collecting system information"
    
    echo "=== SYSTEM INFORMATION ===" > "$OUTDIR/system_info.txt"
    
    # Basic system info
    {
        echo -e "\n--- Basic System Info ---"
        hostnamectl
        echo -e "\n--- OS Release ---"
        cat /etc/os-release
        echo -e "\n--- Uptime and Load ---"
        uptime
        echo -e "\n--- Memory Information ---"
        free -h
        echo -e "\n--- Disk Usage ---"
        df -h
        echo -e "\n--- CPU Information ---"
        lscpu
        echo -e "\n--- Kernel Version ---"
        uname -a
        echo -e "\n--- Boot Parameters ---"
        cat /proc/cmdline 2>/dev/null || echo "Not accessible"
    } >> "$OUTDIR/system_info.txt"
    
    log "SUCCESS" "System information collected"
}

# 2. User and Account Information
collect_user_info() {
    log "INFO" "Collecting user and account information"
    
    {
        echo "=== USER AND ACCOUNT INFORMATION ==="
        echo -e "\n--- Current Logged-in Users ---"
        who -a
        echo -e "\n--- Recent Logins ---"
        last -n 20
        echo -e "\n--- User Accounts ---"
        awk -F: '$3 >= 1000 {print $1 ":" $3 ":" $6}' /etc/passwd
        echo -e "\n--- Sudoers Configuration ---"
        grep -r -v '^#\|^$' /etc/sudoers* 2>/dev/null || echo "No sudoers access"
        echo -e "\n--- Groups ---"
        getent group | grep -E ':(0|1[0-9]{3}|[2-9][0-9]{3}):'
        echo -e "\n--- Password Policies ---"
        grep -E '^PASS_MAX_DAYS|^PASS_MIN_DAYS|^PASS_WARN_AGE' /etc/login.defs
        echo -e "\n--- Root Password Info ---"
        chage -l root 2>/dev/null || echo "Cannot check root password info"
        echo -e "\n--- SSH Authorized Keys ---"
        find /home -name authorized_keys -type f 2>/dev/null | while read file; do
            echo "Found: $file"
            cat "$file"
        done
    } > "$OUTDIR/user_accounts.txt"
    
    log "SUCCESS" "User and account information collected"
}

# 3. Process Information
collect_process_info() {
    log "INFO" "Collecting process information"
    
    echo "=== PROCESS INFORMATION ===" > "$OUTDIR/processes/processes.txt"
    ps aux >> "$OUTDIR/processes/processes.txt"
    
    echo "=== PROCESS TREE ===" > "$OUTDIR/processes/process_tree.txt"
    pstree -a >> "$OUTDIR/processes/process_tree.txt" 2>/dev/null || echo "pstree not available" >> "$OUTDIR/processes/process_tree.txt"
    
    echo "=== TOP MEMORY PROCESSES ===" > "$OUTDIR/processes/top_memory.txt"
    ps aux --sort=-%mem | head -20 >> "$OUTDIR/processes/top_memory.txt"
    
    echo "=== TOP CPU PROCESSES ===" > "$OUTDIR/processes/top_cpu.txt"
    ps aux --sort=-%cpu | head -20 >> "$OUTDIR/processes/top_cpu.txt"
    
    echo "=== OPEN FILES ===" > "$OUTDIR/processes/open_files.txt"
    lsof +c 0 >> "$OUTDIR/processes/open_files.txt" 2>/dev/null || echo "lsof not available" >> "$OUTDIR/processes/open_files.txt"
    
    log "SUCCESS" "Process information collected"
}

# 4. Network Information
collect_network_info() {
    log "INFO" "Collecting network information"
    
    {
        echo "=== NETWORK INFORMATION ==="
        echo -e "\n--- Network Interfaces ---"
        ip addr show
        echo -e "\n--- Routing Table ---"
        ip route show
    } > "$OUTDIR/network/network_overview.txt"
    
    echo "=== LISTENING PORTS ===" > "$OUTDIR/network/listening_ports.txt"
    if command -v netstat &> /dev/null; then
        netstat -tulpn >> "$OUTDIR/network/listening_ports.txt" 2>/dev/null
    else
        ss -tulpn >> "$OUTDIR/network/listening_ports.txt" 2>/dev/null
    fi
    
    echo "=== ACTIVE CONNECTIONS ===" > "$OUTDIR/network/active_connections.txt"
    if command -v netstat &> /dev/null; then
        netstat -tupn >> "$OUTDIR/network/active_connections.txt" 2>/dev/null
    else
        ss -tupn >> "$OUTDIR/network/active_connections.txt" 2>/dev/null
    fi
    
    {
        echo "=== ARP TABLE ==="
        ip neighbor show
        echo -e "\n=== DNS CONFIGURATION ==="
        echo "--- /etc/resolv.conf ---"
        cat /etc/resolv.conf
        echo -e "\n--- /etc/hosts ---"
        cat /etc/hosts
    } > "$OUTDIR/network/network_config.txt"
    
    echo "=== IPTABLES RULES ===" > "$OUTDIR/network/iptables_rules.txt"
    iptables -L -n -v >> "$OUTDIR/network/iptables_rules.txt" 2>/dev/null || echo "iptables not available" >> "$OUTDIR/network/iptables_rules.txt"
    
    echo "=== UFW STATUS ===" > "$OUTDIR/network/ufw_status.txt"
    ufw status verbose >> "$OUTDIR/network/ufw_status.txt" 2>/dev/null || echo "UFW not available" >> "$OUTDIR/network/ufw_status.txt"
    
    # Capture network traffic if requested
    if [[ "$COLLECT_PCAP" == true ]] && command -v tcpdump &> /dev/null; then
        log "INFO" "Capturing network traffic (10 seconds)"
        timeout 10 tcpdump -i any -w "$OUTDIR/network/network_capture.pcap" 2>/dev/null &
        local tcpdump_pid=$!
        sleep 11
        wait $tcpdump_pid 2>/dev/null
        log "SUCCESS" "Network traffic captured"
    fi
    
    log "SUCCESS" "Network information collected"
}

# 5. Service Information
collect_service_info() {
    log "INFO" "Collecting service information"
    
    {
        echo "=== SERVICE INFORMATION ==="
        echo -e "\n--- Systemd Services (Active) ---"
    } > "$OUTDIR/services.txt"
    
    # Systemd services
    if systemctl list-units &> /dev/null; then
        systemctl list-units --type=service --state=running >> "$OUTDIR/services.txt"
        
        echo -e "\n--- Systemd Services (Failed) ---" >> "$OUTDIR/services.txt"
        systemctl list-units --type=service --state=failed >> "$OUTDIR/services.txt"
        
        # Create service details with proper error handling
        echo "=== SERVICE DETAILS ===" > "$OUTDIR/services/service_details.txt"
        systemctl list-units --type=service --all --no-pager | awk '{print $1}' | grep -v 'UNIT' | while read service; do
            if [[ -n "$service" ]]; then
                echo "=== $service ===" >> "$OUTDIR/services/service_details.txt"
                systemctl status "$service" --no-pager >> "$OUTDIR/services/service_details.txt" 2>/dev/null
                echo -e "\n" >> "$OUTDIR/services/service_details.txt"
            fi
        done
    fi
    
    # SysV init services
    if command -v service &> /dev/null; then
        echo -e "\n--- SysV Services ---" >> "$OUTDIR/services.txt"
        service --status-all >> "$OUTDIR/services.txt" 2>/dev/null || echo "SysV service info not available" >> "$OUTDIR/services.txt"
    fi
    
    # Cron jobs
    {
        echo -e "\n=== CRON JOBS ==="
        echo "--- User Crontabs ---"
    } >> "$OUTDIR/services.txt"
    
    for user in $(cut -f1 -d: /etc/passwd); do
        echo "--- Crontab for $user ---" >> "$OUTDIR/services.txt"
        crontab -l -u "$user" 2>/dev/null >> "$OUTDIR/services.txt" || echo "No crontab for $user or access denied" >> "$OUTDIR/services.txt"
    done
    
    echo -e "\n--- System Cron ---" >> "$OUTDIR/services.txt"
    ls -la /etc/cron.* 2>/dev/null >> "$OUTDIR/services.txt" || echo "No system cron directories" >> "$OUTDIR/services.txt"
    
    log "SUCCESS" "Service information collected"
}

# 6. Package and Software Information
collect_package_info() {
    log "INFO" "Collecting package and software information"
    
    {
        echo "=== PACKAGE INFORMATION ==="
        echo -e "\n--- Installed Packages (dpkg) ---"
    } > "$OUTDIR/packages.txt"
    
    # DPKG packages
    if command -v dpkg &> /dev/null; then
        dpkg -l >> "$OUTDIR/packages.txt"
        
        echo -e "\n--- Recently Installed Packages ---" >> "$OUTDIR/packages.txt"
        grep -h "install " /var/log/dpkg.log* 2>/dev/null | tail -20 >> "$OUTDIR/packages.txt" || echo "No dpkg log found" >> "$OUTDIR/packages.txt"
    fi
    
    # APT sources
    echo -e "\n--- APT Sources ---" >> "$OUTDIR/packages.txt"
    find /etc/apt -name "*.list" -exec cat {} \; 2>/dev/null >> "$OUTDIR/packages.txt" || echo "No APT sources found" >> "$OUTDIR/packages.txt"
    
    # Snap packages
    if command -v snap &> /dev/null; then
        echo -e "\n--- Snap Packages ---" >> "$OUTDIR/packages.txt"
        snap list >> "$OUTDIR/packages.txt" 2>/dev/null || echo "Snap not available" >> "$OUTDIR/packages.txt"
    fi
    
    log "SUCCESS" "Package information collected"
}

# 7. File System and Suspicious Files
collect_filesystem_info() {
    log "INFO" "Collecting filesystem and suspicious file information"
    
    {
        echo "=== FILESYSTEM INFORMATION ==="
        echo -e "\n--- Mounted Filesystems ---"
        mount
        echo -e "\n--- Filesystem Details ---"
        df -Th
    } > "$OUTDIR/files/filesystem.txt"
    
    echo "=== SUID/SGID FILES ===" > "$OUTDIR/files/suid_sgid_files.txt"
    find / -type f \( -perm -4000 -o -perm -2000 \) -exec ls -la {} \; 2>/dev/null >> "$OUTDIR/files/suid_sgid_files.txt" || echo "Error finding SUID/SGID files" >> "$OUTDIR/files/suid_sgid_files.txt"
    
    echo "=== WORLD WRITABLE FILES ===" > "$OUTDIR/files/world_writable.txt"
    find / -type f -perm -o+w -exec ls -la {} \; 2>/dev/null | head -100 >> "$OUTDIR/files/world_writable.txt" || echo "Error finding world writable files" >> "$OUTDIR/files/world_writable.txt"
    
    echo "=== SUSPICIOUS FILES IN TEMP ===" > "$OUTDIR/files/suspicious_tmp_files.txt"
    find /tmp /var/tmp -type f \( -name "*.exe" -o -name "*.sh" -o -name "*.py" -o -name "*.pl" -o -name "*.php" \) -exec ls -la {} \; 2>/dev/null >> "$OUTDIR/files/suspicious_tmp_files.txt" || echo "No suspicious files found" >> "$OUTDIR/files/suspicious_tmp_files.txt"
    
    # File hashes if requested
    if [[ "$INCLUDE_HASHES" == true ]]; then
        log "INFO" "Calculating file hashes (this may take a while)"
        
        # Hash important binaries
        {
            echo "=== IMPORTANT BINARY HASHES ==="
            echo "File: SHA256 Hash"
            echo "-----------------"
        } > "$OUTDIR/files/important_binaries_hashes.txt"
        
        important_binaries=("/bin/bash" "/bin/sh" "/usr/bin/sudo" "/usr/bin/passwd" "/usr/bin/chsh" "/usr/bin/chfn")
        
        for binary in "${important_binaries[@]}"; do
            if [[ -f "$binary" ]]; then
                hash=$(sha256sum "$binary" 2>/dev/null | cut -d' ' -f1)
                if [[ -n "$hash" ]]; then
                    echo "$binary: $hash" >> "$OUTDIR/files/important_binaries_hashes.txt"
                else
                    echo "$binary: Cannot hash" >> "$OUTDIR/files/important_binaries_hashes.txt"
                fi
            fi
        done
        
        # Hash files in common malware locations
        echo "=== SUSPICIOUS LOCATION FILE HASHES ===" > "$OUTDIR/files/suspicious_location_hashes.txt"
        suspicious_locations=("/tmp" "/var/tmp" "/dev/shm")
        
        for location in "${suspicious_locations[@]}"; do
            if [[ -d "$location" ]]; then
                echo -e "\n--- Files in $location ---" >> "$OUTDIR/files/suspicious_location_hashes.txt"
                find "$location" -type f -exec sha256sum {} \; 2>/dev/null >> "$OUTDIR/files/suspicious_location_hashes.txt" || echo "Cannot access $location" >> "$OUTDIR/files/suspicious_location_hashes.txt"
            fi
        done
    fi
    
    log "SUCCESS" "Filesystem information collected"
}

# 8. Log Files Analysis
collect_logs() {
    log "INFO" "Collecting and analyzing log files"
    
    {
        echo "=== LOG FILES ANALYSIS ==="
        echo -e "\n--- System Log (Last 100 lines) ---"
        tail -100 /var/log/syslog 2>/dev/null || echo "No syslog"
        echo -e "\n--- Auth Log (Last 100 lines) ---"
        tail -100 /var/log/auth.log 2>/dev/null || echo "No auth.log"
    } > "$OUTDIR/logs/log_analysis.txt"
    
    echo "=== FAILED LOGIN ATTEMPTS ===" > "$OUTDIR/logs/failed_logins.txt"
    grep "Failed password" /var/log/auth.log 2>/dev/null | tail -50 >> "$OUTDIR/logs/failed_logins.txt" || echo "No failed login data" >> "$OUTDIR/logs/failed_logins.txt"
    
    echo "=== SUCCESSFUL LOGINS ===" > "$OUTDIR/logs/successful_logins.txt"
    grep "Accepted password" /var/log/auth.log 2>/dev/null | tail -50 >> "$OUTDIR/logs/successful_logins.txt" || echo "No successful login data" >> "$OUTDIR/logs/successful_logins.txt"
    
    echo "=== SSH LOGINS ===" > "$OUTDIR/logs/ssh_logins.txt"
    grep "sshd" /var/log/auth.log 2>/dev/null | tail -50 >> "$OUTDIR/logs/ssh_logins.txt" || echo "No SSH login data" >> "$OUTDIR/logs/ssh_logins.txt"
    
    # Copy important log files
    log_files=("/var/log/syslog" "/var/log/auth.log" "/var/log/kern.log" "/var/log/dpkg.log")
    
    for log_file in "${log_files[@]}"; do
        if [[ -f "$log_file" ]]; then
            local base_name=$(basename "$log_file")
            tail -"$MAX_LOG_SIZE" "$log_file" > "$OUTDIR/logs/${base_name}_copy.txt" 2>/dev/null || echo "Cannot copy $log_file" > "$OUTDIR/logs/${base_name}_copy.txt"
        fi
    done
    
    log "SUCCESS" "Log files collected and analyzed"
}

# 9. Security Configuration
collect_security_config() {
    log "INFO" "Collecting security configuration"
    
    {
        echo "=== SECURITY CONFIGURATION ==="
        echo -e "\n--- SSH Configuration ---"
        grep -v "^#" /etc/ssh/sshd_config 2>/dev/null | grep -v "^$" || echo "SSH config not accessible"
        echo -e "\n--- PAM Configuration Files ---"
        ls -la /etc/pam.d/ 2>/dev/null || echo "PAM config not accessible"
    } > "$OUTDIR/security/security_config.txt"
    
    echo "=== AUDITD CONFIGURATION ===" > "$OUTDIR/security/auditd_info.txt"
    if command -v auditctl &> /dev/null; then
        echo "--- Audit Rules ---" >> "$OUTDIR/security/auditd_info.txt"
        auditctl -l >> "$OUTDIR/security/auditd_info.txt" 2>/dev/null || echo "No audit rules" >> "$OUTDIR/security/auditd_info.txt"
        
        echo -e "\n--- Audit Status ---" >> "$OUTDIR/security/auditd_info.txt"
        auditctl -s >> "$OUTDIR/security/auditd_info.txt" 2>/dev/null || echo "Cannot get audit status" >> "$OUTDIR/security/auditd_info.txt"
    else
        echo "auditctl not available" >> "$OUTDIR/security/auditd_info.txt"
    fi
    
    {
        echo "=== SELINUX/APPARMOR STATUS ==="
        echo -e "\n--- SELinux Status ---"
    } > "$OUTDIR/security/security_modules.txt"
    
    # SELinux
    if command -v sestatus &> /dev/null; then
        sestatus >> "$OUTDIR/security/security_modules.txt"
    else
        echo "SELinux not available" >> "$OUTDIR/security/security_modules.txt"
    fi
    
    # AppArmor
    if command -v aa-status &> /dev/null; then
        echo -e "\n--- AppArmor Status ---" >> "$OUTDIR/security/security_modules.txt"
        aa-status >> "$OUTDIR/security/security_modules.txt" 2>/dev/null || echo "AppArmor not active" >> "$OUTDIR/security/security_modules.txt"
    else
        echo -e "\nAppArmor not available" >> "$OUTDIR/security/security_modules.txt"
    fi
    
    log "SUCCESS" "Security configuration collected"
}

# 10. Kernel and System Hardening
collect_kernel_info() {
    log "INFO" "Collecting kernel and system hardening information"
    
    {
        echo "=== KERNEL AND SYSTEM HARDENING ==="
        echo -e "\n--- Kernel Parameters ---"
        sysctl -a 2>/dev/null | grep -E "(execshield|randomize|protect|restrict|seccomp)" || echo "Cannot read kernel parameters"
        echo -e "\n--- ASLR Status ---"
        cat /proc/sys/kernel/randomize_va_space 2>/dev/null || echo "Cannot read ASLR status"
        echo -e "\n--- Kernel Modules ---"
        lsmod 2>/dev/null || echo "Cannot read kernel modules"
    } > "$OUTDIR/kernel_hardening.txt"
    
    log "SUCCESS" "Kernel and hardening information collected"
}

# 11. Malware Scanning (if tools available)
run_malware_scans() {
    log "INFO" "Running malware scans (if tools available)"
    
    echo "=== MALWARE SCAN RESULTS ===" > "$OUTDIR/malware_scan.txt"
    
    # chkrootkit
    if command -v chkrootkit &> /dev/null; then
        log "INFO" "Running chkrootkit scan"
        echo -e "\n--- chkrootkit Results ---" >> "$OUTDIR/malware_scan.txt"
        chkrootkit 2>/dev/null >> "$OUTDIR/malware_scan.txt" || echo "chkrootkit scan failed" >> "$OUTDIR/malware_scan.txt"
    fi
    
    # rkhunter
    if command -v rkhunter &> /dev/null; then
        log "INFO" "Running rkhunter scan"
        echo -e "\n--- rkhunter Results ---" >> "$OUTDIR/malware_scan.txt"
        rkhunter --check --sk 2>/dev/null >> "$OUTDIR/malware_scan.txt" || echo "rkhunter scan failed" >> "$OUTDIR/malware_scan.txt"
    fi
    
    # lynis (security audit)
    if command -v lynis &> /dev/null && [[ "$QUICK_MODE" == false ]]; then
        log "INFO" "Running lynis security audit"
        echo -e "\n--- Lynis Security Audit ---" >> "$OUTDIR/malware_scan.txt"
        lynis audit system --quick 2>/dev/null >> "$OUTDIR/malware_scan.txt" || echo "Lynis audit failed" >> "$OUTDIR/malware_scan.txt"
    fi
    
    log "SUCCESS" "Malware scans completed"
}

# 12. Generate Summary Report
generate_summary() {
    log "INFO" "Generating summary report"
    
    local end_time=$(date '+%Y-%m-%d %H:%M:%S')
    local file_count=$(find "$OUTDIR" -type f | wc -l)
    local dir_count=$(find "$OUTDIR" -type d | wc -l)
    
    cat > "$OUTDIR/triage_summary.txt" << EOF
UBUNTU SERVER SECURITY TRIAGE SUMMARY
=====================================

Generated: $end_time
Hostname: $(hostname)
Kernel: $(uname -r)
Script Directory: $SCRIPT_DIR
Output Directory: $OUTDIR

COLLECTION SUMMARY:
-------------------
- System Information: Collected
- User Accounts: Collected
- Process Information: Collected
- Network Information: Collected
- Service Information: Collected
- Package Information: Collected
- Filesystem Information: Collected
- Log Analysis: Collected
- Security Configuration: Collected
- Kernel Hardening: Collected
- Malware Scans: $(if command -v chkrootkit &> /dev/null || command -v rkhunter &> /dev/null; then echo "Completed"; else echo "Skipped (tools not available)"; fi)

STATISTICS:
-----------
Directories Created: $dir_count
Files Generated: $file_count

OUTPUT STRUCTURE:
----------------
$OUTDIR/
├── system_info.txt
├── user_accounts.txt
├── packages.txt
├── services.txt
├── kernel_hardening.txt
├── malware_scan.txt
├── triage_summary.txt
├── processes/
├── network/
├── files/
├── logs/
├── services/
├── security/
└── execution.log

IMMEDIATE ACTIONS TO CONSIDER:
------------------------------
1. Review suspicious files in /tmp and /var/tmp
2. Check for unauthorized SUID/SGID files
3. Verify unknown network connections
4. Audit user accounts and SSH keys
5. Review failed login attempts
6. Check for world-writable files
7. Verify service configurations
8. Review cron jobs for suspicious activity

CRITICAL FILES TO REVIEW:
-------------------------
- $OUTDIR/files/suid_sgid_files.txt
- $OUTDIR/files/suspicious_tmp_files.txt
- $OUTDIR/network/listening_ports.txt
- $OUTDIR/logs/failed_logins.txt
- $OUTDIR/user_accounts.txt
- $OUTDIR/services.txt

NOTE: This report is for triage purposes only.
Further investigation may be required for comprehensive analysis.

EOF

    log "SUCCESS" "Summary report generated"
}

# Main execution function
main() {
    log "INFO" "=== Ubuntu Server Defensive Security Toolkit Started ==="
    log "INFO" "Script: $SCRIPT_DIR/$SCRIPT_NAME"
    
    # Initial checks
    check_root
    init_directory
    check_dependencies
    
    # Start collection
    local start_time=$(date +%s)
    
    collect_system_info
    collect_user_info
    collect_process_info
    collect_network_info
    collect_service_info
    collect_package_info
    collect_filesystem_info
    collect_logs
    collect_security_config
    collect_kernel_info
    
    if [[ "$QUICK_MODE" == false ]]; then
        run_malware_scans
    else
        log "INFO" "Skipping malware scans (Quick Mode)"
    fi
    
    generate_summary
    
    local end_time=$(date +%s)
    local duration=$((end_time - start_time))
    
    log "SUCCESS" "=== Collection completed in $duration seconds ==="
    log "INFO" "All reports saved in: $OUTDIR"
    log "INFO" "Review $OUTDIR/triage_summary.txt for immediate actions"
    
    # Display final summary
    echo
    echo "================================================================"
    echo "TRIAGE COLLECTION COMPLETED SUCCESSFULLY!"
    echo "================================================================"
    echo "Output Location: $OUTDIR"
    echo "Files Generated: $(find "$OUTDIR" -type f | wc -l)"
    echo "Execution Time: $duration seconds"
    echo
    echo "Review the triage_summary.txt file for immediate actions."
    echo "================================================================"
    
    # Show directory structure
    echo -e "\nDirectory Structure:"
    tree "$OUTDIR" 2>/dev/null || find "$OUTDIR" -type f | head -20
}

# Signal handling
cleanup() {
    log "WARNING" "Script interrupted - cleaning up"
    exit 1
}

trap cleanup INT TERM

# Run main function
main "$@"
