# Secure OS (CS5101) - Mission 22: Secure the Machine

Team Kaizen

We imported the instructor's VM (Ubuntu 24.04.5, MATE) into VirtualBox, audited it, found 12 security weaknesses, fixed all of them and re-tested each one before and after a reboot. The final result was 12/12 fixed.

| # | Problem | Fix |
|---|---|---|
| 1 | umask 000 (new files world-writable) | umask 027 |
| 2 | Credentials file readable by everyone | chmod 600 |
| 3 | ASLR off | randomize_va_space = 2 |
| 4 | Guest login with no password | guest session disabled |
| 5 | Admin password 123456, never expires | new password, 90-day ageing |
| 6 | Lab folder writable by everyone (777) | chmod 755 |
| 7 | No firewall | ufw deny incoming |
| 8 | Unneeded network services (avahi, cups-browsed) | disabled |
| 9 | No audit log | auditd |
| 10 | 47 pending updates | apt upgrade |
| 11 | No way to detect file changes | SHA-256 baseline |
| 12 | SUID core dumps allowed | suid_dumpable = 0 |

Optional part: in xv6-riscv on QEMU we tested memory isolation, and fixed a bug where any process could kill init and crash the kernel.

## Files

- `report/`: report (docx and pdf) and viva notes
- `scripts/`: `m22_audit.sh` (baseline), `i.sh` (checks), `f.sh` (fixes), `v.sh` (before/after tests)
- `xv6/`: setup script and the two patches
- `screenshots/`: evidence used in the report
