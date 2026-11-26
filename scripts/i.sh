#!/usr/bin/env bash
# Mission 22 - focused investigation, READ-ONLY. Usage: bash i.sh <section 1..4>
umask 077
s="${1:-1}"
h(){ printf '\n\033[1;34m### %s\033[0m\n' "$*"; }
case "$s" in
1)
h "umask now: $(umask)  | sources:"
grep -rsnE '^\s*[^#]*umask' /etc/profile /etc/bash.bashrc /etc/login.defs /etc/profile.d/ /root/.bashrc /root/.profile /home/*/.bashrc /home/*/.profile /etc/pam.d/ /etc/systemd/system.conf /etc/environment 2>/dev/null
grep -nE '^\s*(UMASK|USERGROUPS_ENAB)' /etc/login.defs
h "/opt"; ls -la /opt
h "/opt/secureos-lab (recursive)"; ls -laR /opt/secureos-lab 2>/dev/null | head -40
h "lab text files (first lines)"
find /opt/secureos-lab -maxdepth 3 -type f -size -20k 2>/dev/null | head -12 | while read -r f; do echo "--- $f"; head -6 "$f"; done
;;
2)
h "sudoers.d"; ls -la /etc/sudoers.d; for f in /etc/sudoers.d/*; do echo "--- $f"; grep -v '^#' "$f" | grep .; done
h "sudoers (non-comment)"; grep -vE '^\s*(#|$)' /etc/sudoers
h "cron"; grep -vE '^\s*(#|$)' /etc/crontab; ls -la /etc/cron.d; for f in /etc/cron.d/*; do echo "--- $f"; grep -vE '^\s*(#|$)' "$f"; done
for u in $(cut -d: -f1 /etc/passwd); do c=$(crontab -l -u "$u" 2>/dev/null | grep -vE '^\s*(#|$)'); [ -n "$c" ] && echo "--- crontab $u" && echo "$c"; done
h "timers"; systemctl list-timers --no-pager --no-legend | awk '{print $(NF-1), $NF}'
h "accounts with shells / UID0 / empty pw"
awk -F: '$7!~/(nologin|false)$/{print $1, $3, $6, $7}' /etc/passwd
awk -F: '{print $1, $2=="" ? "EMPTY" : substr($2,1,3)}' /etc/shadow | grep -vE ' (\*|!)'
passwd -S vboxuser; chage -l vboxuser | head -4
h "groups of interest"; getent group sudo adm lpadmin docker lxd disk plugdev
;;
3)
h "lightdm / guest / autologin"; grep -rsvE '^\s*(#|$)' /etc/lightdm/ /usr/share/lightdm/lightdm.conf.d/ 2>/dev/null | head -20
h "ssh"; command -v sshd && sshd -T 2>/dev/null | grep -E '^(permitrootlogin|passwordauthentication|permitemptypasswords|maxauthtries|x11forwarding|port) ' || echo "openssh-server NOT installed"
h "listening sockets"; ss -lntupH
h "running services"; systemctl list-units --type=service --state=running --no-pager --no-legend | awk '{print $1}' | tr '\n' ' '; echo
h "firewall"; ufw status verbose 2>&1 | head -5
h "apparmor"; aa-status 2>&1 | grep -E 'profiles|enforce|complain|loaded' | head -6
h "auditd / journald"; systemctl is-active auditd; grep -rsh '^Storage' /etc/systemd/journald.conf /etc/systemd/journald.conf.d/; ls -ld /var/log/journal 2>&1
h "kernel sysctls"; sysctl kernel.randomize_va_space fs.suid_dumpable fs.protected_symlinks fs.protected_hardlinks kernel.kptr_restrict kernel.dmesg_restrict kernel.yama.ptrace_scope
grep -rsHvE '^\s*(#|$)' /etc/sysctl.conf /etc/sysctl.d/ | head -12
;;
4)
h "SUID/SGID (non-standard paths or not packaged)"
find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | while read -r f; do p="$f"; dpkg -S "$p" >/dev/null 2>&1 || dpkg -S "${p#/usr}" >/dev/null 2>&1 || echo "UNPACKAGED $(ls -l "$f")"; done
find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | grep -vE '^/(usr/)?(bin|sbin|lib|libexec)/' | xargs -r ls -l
h "file capabilities"; getcap -r / 2>/dev/null | grep -v snap
h "world-writable files (excl. /proc,/sys,/tmp,/root/m22, ~/.config)"
find / -xdev -type f -perm -0002 ! -path '/proc/*' ! -path '/sys/*' ! -path '/tmp/*' ! -path '/var/tmp/*' ! -path '/root/m22/*' ! -path '/home/*/.config/*' ! -path '/home/*/.cache/*' 2>/dev/null | head -20 | xargs -r ls -l
h "world-writable dirs w/o sticky"; find / -xdev -type d -perm -0002 ! -perm -1000 ! -path '/proc/*' ! -path '/root/m22*' 2>/dev/null | head -10
h "ACLs"; getfacl -R -s -p /opt /etc /srv /home 2>/dev/null | grep -A4 '^# file' | head -20
h "home dirs"; ls -ld /root /home/*
h "readable sensitive files"; find /opt /srv /home /root /var/backups /etc -maxdepth 4 -type f -perm -o+r \( -iname '*secret*' -o -iname '*cred*' -o -iname '*passw*' -o -iname '*.key' -o -iname '*.env' \) 2>/dev/null | xargs -r ls -l
;;
5)
h "anything else the lab planted (files mentioning secureos)"
grep -rIl -i secureos /etc /usr/local /var/lib/systemd /root /home 2>/dev/null | grep -v '^/root/m22' | head -20
h "recently modified config (Nov 10 build day)"; find /etc /usr/local /opt -xdev -newermt 2026-11-10 ! -newermt 2026-11-11 -type f 2>/dev/null | head -30
h "/usr/local"; ls -la /usr/local/bin /usr/local/sbin
;;
esac
