#!/usr/bin/env bash
# audit.sh - read-only security audit for Debian/Ubuntu hosts.
# Checks a handful of common hardening settings and prints PASS/WARN/FAIL.
# Changes nothing on the system. Run as root for full results:
#   sudo ./audit.sh > report.txt

set -u

COLOR=1
[[ "${1:-}" == "--no-color" || ! -t 1 ]] && COLOR=0

pass=0; warn=0; fail=0

say() {  # say LEVEL "message"
    local level=$1 msg=$2 c=""
    case $level in
        PASS) ((pass++)); c='\033[32m' ;;
        WARN) ((warn++)); c='\033[33m' ;;
        FAIL) ((fail++)); c='\033[31m' ;;
        INFO) c='\033[36m' ;;
    esac
    if ((COLOR)); then printf "${c}[%s]\033[0m %s\n" "$level" "$msg"
    else printf "[%s] %s\n" "$level" "$msg"; fi
}

section() { printf "\n== %s ==\n" "$1"; }

have() { command -v "$1" >/dev/null 2>&1; }

[[ $EUID -ne 0 ]] && say WARN "Not running as root: some checks will be skipped or incomplete."

# ---------------------------------------------------------------- SSH
section "SSH"
if have sshd; then
    # the key case varies between versions
    cfg=$(sshd -T 2>&1)
    if [[ -z "$cfg" ]]; then
        say INFO "Could not read effective sshd config (needs root or host keys)."
    else
        root=$(awk 'tolower($1)=="permitrootlogin"{print $2}' <<<"$cfg")
        pwd=$(awk 'tolower($1)=="passwordauthentication"{print $2}' <<<"$cfg")
        tries=$(awk 'tolower($1)=="maxauthtries"{print $2}' <<<"$cfg")
        if [[ -z $root || -z $pwd || -z $tries ]]; then
            say INFO "Could not read SSH settings (needs root)."
        else
            case $root in
                no) say PASS "Root login over SSH is disabled." ;;
                prohibit-password|without-password) say WARN "Root can log in with a key (PermitRootLogin $root)." ;;
                *) say FAIL "Root can log in over SSH (PermitRootLogin $root)." ;;
            esac
            if [[ $pwd == no ]]; then say PASS "Password authentication is disabled (keys only)."
            else say WARN "Password authentication is enabled: brute force is possible."; fi
            if ((tries <= 4)); then say PASS "MaxAuthTries is $tries."
            else say WARN "MaxAuthTries is $tries (4 or lower recommended)."; fi
        fi
    fi
else
    say INFO "OpenSSH server not installed."
fi

# ---------------------------------------------------------------- SSH authorized keys
section "SSH authorized keys"
MAX_KEY_AGE_DAYS=365
found=0; flagged=0

if ! have ssh-keygen; then
    say INFO "ssh-keygen not found - skipped."
else
    while IFS=: read -r user _ _ _ _ home _; do
        file="$home/.ssh/authorized_keys"
        [[ -r $file && -s $file ]] || continue
        found=$((found + 1))

        # Check 1: weak keys (DSA, or RSA under 2048 bits).
        # ssh-keygen -l prints one line per key: BITS FINGERPRINT COMMENT (TYPE)
        while read -r bits _ rest; do
            type=${rest##*(}; type=${type%)}
            comment=${rest% (*}
            if [[ $type == DSA ]] || [[ $type == RSA && $bits -lt 2048 ]]; then
                say FAIL "$file ($user): weak $type $bits-bit key ($comment)"
                flagged=$((flagged + 1))
            fi
        done < <(ssh-keygen -lf "$file" 2>/dev/null)

        # Check 2: file not changed in over a year.
        age_days=$(( ($(date +%s) - $(stat -Lc %Y "$file")) / 86400 ))
        if (( age_days > MAX_KEY_AGE_DAYS )); then
            say WARN "$file ($user): unchanged for $age_days days - check the keys are still needed."
            flagged=$((flagged + 1))
        fi
    done </etc/passwd

    if (( found == 0 )); then
        say INFO "No authorized_keys files found."
    elif (( flagged == 0 )); then
        say PASS "$found authorized_keys file(s): no weak keys, none older than $MAX_KEY_AGE_DAYS days."
    fi
fi

# ---------------------------------------------------------------- Firewall
section "Firewall"
if [[ $EUID -ne 0 ]]; then
    say INFO "Run as root to check the firewall."
elif have ufw && ufw status 2>/dev/null | grep -q "Status: active"; then
    say PASS "ufw is active."
elif have nft && [[ $(nft list ruleset 2>/dev/null | grep -c 'hook input') -gt 0 ]]; then
    say PASS "nftables has an input chain."
elif have iptables && iptables -S INPUT 2>/dev/null | grep -qE '^-P INPUT (DROP|REJECT)'; then
    say PASS "iptables INPUT policy is DROP/REJECT."
else
    say FAIL "No active host firewall found (ufw, nftables or iptables)."
fi

# ---------------------------------------------------------------- Updates
section "Updates"
if dpkg -s unattended-upgrades >/dev/null 2>&1; then
    if grep -qs 'APT::Periodic::Unattended-Upgrade "1"' /etc/apt/apt.conf.d/*; then
        say PASS "Automatic security updates are enabled."
    else
        say WARN "unattended-upgrades is installed but not enabled."
    fi
else
    say WARN "unattended-upgrades is not installed."
fi
if [[ -f /var/run/reboot-required ]]; then
    say WARN "A reboot is required to finish installing updates."
fi

# ---------------------------------------------------------------- Accounts
section "Accounts"
uid0=$(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd)
if [[ -z "$uid0" ]]; then say PASS "Only root has UID 0."
else say FAIL "Other accounts with UID 0: $uid0"; fi

if [[ -r /etc/shadow ]]; then
    empty=$(awk -F: '$2==""{print $1}' /etc/shadow)
    if [[ -z "$empty" ]]; then say PASS "No accounts with an empty password."
    else say FAIL "Accounts with an empty password: $empty"; fi
else
    say INFO "Cannot read /etc/shadow (run as root to check empty passwords)."
fi

shells=$(awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/ {print $1}' /etc/passwd | tr '\n' ' ')
say INFO "Accounts with a login shell: $shells"

# ---------------------------------------------------------------- Kernel settings
section "Kernel (sysctl)"
check_sysctl() {  # check_sysctl key expected description
    local val
    val=$(sysctl -n "$1" 2>/dev/null) || { say INFO "$1 not available."; return; }
    if [[ "$val" == "$2" ]]; then say PASS "$3 ($1 = $val)"
    else say WARN "$3 is off ($1 = $val, expected $2)"; fi
}
check_sysctl kernel.randomize_va_space 2 "Full ASLR"
check_sysctl net.ipv4.tcp_syncookies 1 "SYN flood protection"
check_sysctl net.ipv4.conf.all.accept_redirects 0 "ICMP redirects ignored"
check_sysctl net.ipv4.conf.all.send_redirects 0 "ICMP redirects not sent"
check_sysctl net.ipv4.ip_forward 0 "IP forwarding disabled"

# ---------------------------------------------------------------- Files
section "Files"
ww=$(find /etc /usr /bin /sbin -xdev -type f -perm -0002 2>/dev/null | head -20)
if [[ -z "$ww" ]]; then say PASS "No world-writable files in /etc, /usr, /bin, /sbin."
else say FAIL "World-writable system files:"$'\n'"$ww"; fi

perm=$(stat -c %a /etc/shadow 2>/dev/null)
if [[ -n "$perm" && $((8#$perm & 8#007)) -eq 0 ]]; then say PASS "/etc/shadow is not readable by others ($perm)."
else say FAIL "/etc/shadow permissions are $perm."; fi

suid=$(find / -xdev -type f -perm -4000 2>/dev/null)
say INFO "$(wc -l <<<"$suid") SUID binaries. Review any unusual ones on GTFOBins:"
while read -r f; do printf "        %s\n" "$f"; done <<<"$suid"

# ---------------------------------------------------------------- Network
section "Listening services"
if have ss; then
    ss -tulnH 2>/dev/null | awk '{print "        " $1 "  " $5}' | sort -u
    say INFO "Check that every listening port above is expected."
else
    say INFO "ss not found (install iproute2) - skipped."
fi

# ---------------------------------------------------------------- Summary
printf "\n== Summary ==\n%d pass, %d warn, %d fail\n" "$pass" "$warn" "$fail"
((fail > 0)) && exit 1 || exit 0
