# linux-hardening-audit

A small, read-only Bash script that checks a Debian/Ubuntu machine for common hardening gaps and prints a PASS / WARN / FAIL report. It changes nothing on the system.

I use it on my VM: run it, fix what it flags, run it again.

## Requirements

- Debian or Ubuntu, Bash
- `openssh-server` for the SSH checks, `iproute2` (`ss`) for listening ports
- Run with `sudo` for full results (it still works without, with fewer checks)

## Usage

```bash
git clone https://github.com/felixforsman/linux-hardening-audit
cd linux-hardening-audit
chmod +x audit.sh
sudo ./audit.sh > report.txt
```

Exit code is `1` if any check FAILs, so it can be used in scripts or cron.

## What it checks

| Area | Check | Why it matters |
|---|---|---|
| SSH | `PermitRootLogin`, `PasswordAuthentication`, `MaxAuthTries` (effective config via `sshd -T`) | Root login and passwords over SSH are what brute-force bots try first. My honeypot saw ~200,000 such sessions in a month. |
| Firewall | ufw active, or an nftables input chain, or iptables INPUT policy DROP | Only intended services should be reachable. |
| Updates | `unattended-upgrades` installed and enabled, pending reboot | Most real compromises use known, already-patched bugs. |
| Accounts | Extra UID 0 accounts, empty passwords, accounts with a login shell | Classic persistence tricks. |
| Kernel | ASLR, SYN cookies, ICMP redirects, IP forwarding (`sysctl`) | Cheap protections against memory exploits and network tricks. |
| Files | World-writable system files, `/etc/shadow` permissions, SUID binaries | Common local privilege escalation paths (see GTFOBins). |
| Network | Listening TCP/UDP ports (`ss`) | Every open port is attack surface. |

## Run on a Kali Linux VM (Kali is not hardened by default, so warnings are expected)

```

== SSH ==
[WARN] Root can log in with a key (PermitRootLogin prohibit-password).
[WARN] Password authentication is enabled: brute force is possible.
[WARN] MaxAuthTries is 6 (4 or lower recommended).

== SSH authorized keys ==
[INFO] No authorized_keys files found.

== Firewall ==
[PASS] ufw is active.

== Updates ==
[WARN] unattended-upgrades is not installed.

== Kernel (sysctl) ==
[WARN] ICMP redirects not sent is off (net.ipv4.conf.all.send_redirects = 1, expected 0)

== Files ==
[INFO] 49 SUID binaries. Review any unusual ones on GTFOBins:
        (list trimmed)

== Summary ==
9 pass, 5 warn, 0 fail

(PASS and INFO lines trimmed)
```

## Fixing common findings

| Finding | Fix |
|---|---|
| Root login / password auth over SSH | In `/etc/ssh/sshd_config.d/hardening.conf`: `PermitRootLogin no`, `PasswordAuthentication no`, `MaxAuthTries 3`, then `sudo systemctl restart ssh` (set up key login first!) |
| No automatic updates | `sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades` |
| ICMP redirects not sent | `net.ipv4.conf.all.send_redirects = 0` in `/etc/sysctl.d/99-hardening.conf`, then `sudo sysctl --system` |
| Weak or old SSH keys | Remove DSA and RSA keys under 2048 bits from `~/.ssh/authorized_keys` and replace them with `ssh-keygen -t ed25519` |

## Testing

- `shellcheck audit.sh` passes with no warnings.
- Run on a Kali Linux VM as root and as a normal user, to check both paths (unprivileged runs print INFO instead of guessing).
- The authorized_keys check was tested with a deliberately weak 1024-bit RSA key, which it flagged as FAIL.
- Not yet tested on Ubuntu Server. That is the next step.

## Limitations

- Debian/Ubuntu only (uses `dpkg` and apt config).
- A quick baseline, not a full benchmark. For a complete audit use [Lynis](https://cisofy.com/lynis/) or the CIS benchmarks.
