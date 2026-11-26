#!/usr/bin/env bash
# Mission 22 baseline audit - READ-ONLY. Changes nothing on the system.
# Usage: sudo bash m22_audit.sh [before|after]
# Output: /root/m22/<tag>/*.txt (raw evidence) and /root/m22/<tag>/findings.txt (flagged leads)
set -u
umask 077
TAG="${1:-before}"
OUT="/root/m22/$TAG"
mkdir -p "$OUT"; chmod 700 /root/m22
F="$OUT/findings.txt"; : > "$F"
flag(){ echo "[$1] $2" | tee -a "$F"; }   # $1 = HIGH/MED/LOW/INFO
sec(){ echo "===== $1 =====" >> "$OUT/$2"; }
run(){ local file="$1"; shift; { echo "\$ $*"; eval "$@" 2>&1; echo; } >> "$OUT/$file"; }

[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo -i first)"; exit 1; }
echo "Mission 22 audit ($TAG) - $(date)" | tee -a "$F"

# ---------- System profile ----------
run system.txt 'cat /etc/os-release'
run system.txt 'uname -a'
run system.txt 'hostnamectl 2>/dev/null || hostname'
run system.txt 'ip -br a'
run system.txt 'lsmod | grep -i vbox'
. /etc/os-release
flag INFO "OS: $PRETTY_NAME | kernel $(uname -r) | arch $(uname -m)"

# ---------- Users & authentication ----------
run users.txt 'cat /etc/passwd'
run users.txt 'getent group sudo adm docker lxd disk shadow wheel'
run users.txt 'ls -l /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers'
run users.txt 'cat /etc/sudoers | grep -v "^#" | grep -v "^$"'
run users.txt 'for f in /etc/sudoers.d/*; do echo "--- $f"; ls -l "$f"; grep -v "^#" "$f"; done'
run users.txt 'passwd -Sa'
run users.txt 'lastlog 2>/dev/null | grep -v Never'
HUMANS=$(awk -F: '$3>=1000 && $3<65534{print $1}' /etc/passwd | tr '\n' ' ')
flag INFO "Human accounts (UID>=1000): $HUMANS"
flag INFO "sudo group: $(getent group sudo | cut -d: -f4)"
U0=$(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd | tr '\n' ' ')
[ -n "$U0" ] && flag HIGH "Extra UID-0 account(s): $U0"
EMPTY=$(awk -F: '($2==""){print $1}' /etc/shadow | tr '\n' ' ')
[ -n "$EMPTY" ] && flag HIGH "Empty password field in /etc/shadow: $EMPTY"
NOLOCK=$(awk -F: '$3<1000 && $3!=0 && $7!~/(nologin|false|sync|halt|shutdown)$/{print $1":"$7}' /etc/passwd | tr '\n' ' ')
[ -n "$NOLOCK" ] && flag MED "System account(s) with a login shell: $NOLOCK"
for g in docker lxd disk shadow adm; do m=$(getent group $g | cut -d: -f4); [ -n "$m" ] && flag MED "Members of privileged group '$g': $m"; done
SH=$(stat -c '%a %U:%G' /etc/shadow); case "$SH" in 640*|600*|0*|400*) ;; *) flag HIGH "/etc/shadow mode is $SH (expected 640 root:shadow)";; esac
PW=$(stat -c '%a' /etc/passwd); [ "$PW" != 644 ] && flag HIGH "/etc/passwd mode is $PW (expected 644)"
SU=$(stat -c '%a' /etc/sudoers); [ "$SU" != 440 ] && flag HIGH "/etc/sudoers mode is $SU (expected 440)"
NP=$(grep -rhE '^[^#].*NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | tr '\n' ' | ')
[ -n "$NP" ] && flag HIGH "NOPASSWD sudo rule(s): $NP"
for f in /etc/sudoers.d/*; do [ -f "$f" ] && [ "$(stat -c %a "$f")" != 440 ] && flag MED "sudoers drop-in $f mode $(stat -c %a "$f")"; done
for u in $HUMANS; do l=$(sudo -l -U "$u" 2>/dev/null | sed -n '/may run/,$p' | tail -n +2 | tr -s ' ' | tr '\n' ';'); [ -n "$l" ] && flag INFO "sudo -l $u:$l"; done
PMD=$(awk '/^PASS_MAX_DAYS/{print $2}' /etc/login.defs); [ "${PMD:-99999}" -ge 365 ] && flag LOW "PASS_MAX_DAYS=$PMD (no password ageing)"

# Guest session / autologin (display manager)
run users.txt 'grep -rsE "allow-guest|autologin|greeter-show-manual" /etc/lightdm/ /usr/share/lightdm/lightdm.conf.d/'
grep -rqsE '^\s*allow-guest\s*=\s*true' /etc/lightdm/ /usr/share/lightdm/lightdm.conf.d/ && flag MED "LightDM guest session enabled (allow-guest=true)"
AL=$(grep -rshE '^\s*autologin-user\s*=' /etc/lightdm/ | head -1); [ -n "$AL" ] && flag MED "Autologin configured: $AL"

# ---------- Home dirs, SSH keys ----------
run homes.txt 'ls -ld /root /home/*'
for d in /home/*; do m=$(stat -c %a "$d"); [ "${m: -1}" != 0 ] && flag MED "Home dir $d is mode $m (others can read/enter)"; done
[ "$(stat -c %a /root)" != 700 ] && flag MED "/root is mode $(stat -c %a /root)"
run homes.txt 'find /root /home -maxdepth 3 \( -name authorized_keys -o -name "id_*" -o -name .bash_history -o -name "*.pem" \) -exec ls -l {} \;'
while read -r k; do flag HIGH "Private key readable by others: $k"; done < <(find /root /home /etc /opt -name 'id_*' ! -name '*.pub' -perm -o+r 2>/dev/null)

# ---------- Sensitive / world-readable / world-writable files ----------
run files.txt 'find /opt /srv /var/www /var/backups /home /root /etc -maxdepth 4 -type f -perm -o+r \( -iname "*secret*" -o -iname "*passw*" -o -iname "*cred*" -o -iname "*.key" -o -iname "*backup*" -o -iname "*.sql" -o -iname "*.env" \) -exec ls -l {} \;'
while read -r f; do flag HIGH "Sensitive-looking file readable by others: $(ls -l "$f" | awk '{print $1,$3":"$4,$NF}')"; done < <(find /opt /srv /var/www /var/backups /home /root -maxdepth 4 -type f -perm -o+r \( -iname "*secret*" -o -iname "*passw*" -o -iname "*cred*" -o -iname "*.key" -o -iname "*.sql" -o -iname "*.env" -o -iname "*confidential*" \) 2>/dev/null)
run files.txt 'find / -xdev -type f -perm -0002 ! -path "/proc/*" ! -path "/sys/*" ! -path "/tmp/*" ! -path "/var/tmp/*" ! -path "/dev/*" -exec ls -l {} \;'
while read -r f; do flag HIGH "World-writable file: $f"; done < <(find / -xdev -type f -perm -0002 ! -path '/proc/*' ! -path '/sys/*' ! -path '/tmp/*' ! -path '/var/tmp/*' ! -path '/dev/*' ! -path '/root/m22/*' 2>/dev/null | head -30)
while read -r d; do flag MED "World-writable dir without sticky bit: $d"; done < <(find / -xdev -type d -perm -0002 ! -perm -1000 ! -path '/proc/*' ! -path '/sys/*' ! -path '/root/m22*' 2>/dev/null | head -20)
run files.txt 'getfacl -R -s -p /opt /srv /etc /home 2>/dev/null'
while read -r f; do flag MED "Extended ACL present: $f"; done < <(getfacl -R -s -p /opt /srv /etc /var/www 2>/dev/null | awk '/^# file:/{print $3}' | head -15)

# ---------- SUID/SGID & capabilities ----------
run suid.txt 'find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -exec ls -l {} \;'
while read -r f; do
  if ! dpkg -S "$f" >/dev/null 2>&1 && ! dpkg -S "${f#/usr}" >/dev/null 2>&1; then flag HIGH "SUID/SGID binary not from any package: $(ls -l "$f" | awk '{print $1,$3,$NF}')"; fi
  case "$(basename "$f")" in find|vim|vim.*|nano|less|more|python*|perl|bash|sh|dash|cp|mv|tar|nmap|awk|gawk|env|tee|base64|xxd|zip|wget|curl|nc*|socat|php*|ruby*|node|docker) flag HIGH "SUID/SGID on shell-capable program: $(ls -l "$f" | awk '{print $1,$3,$NF}')";; esac
done < <(find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null)
run caps.txt 'getcap -r / 2>/dev/null'
while read -r l; do case "$l" in */ping*|*/mtr-packet*|*gst-ptp-helper*|*/snap/*) ;; *) flag HIGH "File capability: $l";; esac; done < <(getcap -r / 2>/dev/null)

# ---------- Cron / timers ----------
run cron.txt 'cat /etc/crontab'
run cron.txt 'ls -la /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly'
run cron.txt 'for f in /etc/cron.d/*; do echo "--- $f"; cat "$f"; done'
run cron.txt 'for u in $(cut -d: -f1 /etc/passwd); do c=$(crontab -l -u $u 2>/dev/null | grep -v "^#"); [ -n "$c" ] && echo "--- $u" && echo "$c"; done'
run cron.txt 'systemctl list-timers --all --no-pager'
# scripts referenced by cron that others can write
{ grep -hvE '^\s*(#|$|[A-Z_]+=)' /etc/crontab /etc/cron.d/* 2>/dev/null; for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u "$u" 2>/dev/null | grep -vE '^\s*(#|$)'; done; } | grep -oE '/[^ ;|&>]+' | sort -u | while read -r p; do
  [ -e "$p" ] || continue
  case "$p" in /dev/*|/proc/*) continue;; esac
  p=$(readlink -f "$p")
  m=$(stat -c '%a %U:%G' "$p"); w=$(stat -c %A "$p")
  [ "${w:8:1}" = w ] && flag HIGH "Cron references world-writable path: $p ($m)"
  [ -f "$p" ] && [ "$(stat -c %U "$p")" != root ] && flag MED "Cron references non-root-owned file: $p ($m)"
  d=$(dirname "$p"); [ "$(stat -c %A "$d" | cut -c9)" = w ] && flag HIGH "Cron script directory is world-writable: $d"
done
for f in /etc/cron.d/* /etc/cron.*/* /etc/crontab; do [ -f "$f" ] && [ "$(stat -c %A "$f" | cut -c9)" = w ] && flag HIGH "World-writable cron file: $f"; done

# ---------- Processes & services ----------
run procs.txt 'ps -eo user,pid,ppid,cmd --sort=user'
run services.txt 'systemctl list-units --type=service --state=running --no-pager'
run services.txt 'systemctl list-unit-files --type=service --state=enabled --no-pager'
NSVC=$(systemctl list-units --type=service --state=running --no-pager --no-legend | wc -l)
flag INFO "Running services: $NSVC"
for s in telnet.socket inetd xinetd vsftpd proftpd pure-ftpd apache2 nginx mysql mariadb postgresql smbd nmbd rpcbind nfs-server cups cups-browsed avahi-daemon tftpd-hpa snmpd rsh.socket rlogin.socket exim4 postfix bind9 named redis-server mongod memcached squid docker vncserver x11vnc xrdp; do
  systemctl is-active --quiet "$s" 2>/dev/null && flag MED "Service running: $s ($(systemctl is-enabled $s 2>/dev/null))"
done
# custom (non-package) unit files
for u in /etc/systemd/system/*.service; do [ -f "$u" ] && [ ! -L "$u" ] || continue
  usr=$(awk -F= '/^User=/{print $2}' "$u"); ex=$(awk -F= '/^ExecStart=/{print $2}' "$u" | head -1)
  flag MED "Custom service $(basename "$u") User=${usr:-root} ExecStart=$ex"
  b=$(echo "$ex" | awk '{print $1}' | sed 's/^[-@+!]*//'); [ -e "$b" ] && [ "$(stat -c %A "$b" | cut -c9)" = w ] && flag HIGH "Service binary world-writable: $b"
  [ "$(stat -c %A "$u" | cut -c9)" = w ] && flag HIGH "Unit file world-writable: $u"
done
# root processes running from unusual places
ps -eo user,pid,cmd --no-headers | awk '$1=="root"' | grep -E '/tmp/|/dev/shm|/home/|http\.server|nc -l|ncat|socat|SimpleHTTP|python[0-9.]* -m' | grep -v grep | while read -r l; do flag HIGH "Root process from unusual location: $l"; done

# ---------- Network ----------
run ports.txt 'ss -lntup'
ss -lntupH 2>/dev/null | awk '{print $5, $7}' | grep -vE '^(127\.|\[::1\]|::1)' | while read -r a p; do flag MED "Listening on non-loopback: $a $p"; done
run firewall.txt 'ufw status verbose'
run firewall.txt 'iptables -S 2>/dev/null; nft list ruleset 2>/dev/null | head -50'
ufw status 2>/dev/null | grep -q 'Status: active' || flag MED "Host firewall (ufw) inactive"
if command -v sshd >/dev/null; then
  run ssh.txt 'sshd -T'
  T=$(sshd -T 2>/dev/null)
  echo "$T" | grep -qi '^permitrootlogin yes' && flag HIGH "SSH PermitRootLogin yes"
  echo "$T" | grep -qi '^permitemptypasswords yes' && flag HIGH "SSH PermitEmptyPasswords yes"
  echo "$T" | grep -qi '^passwordauthentication yes' && flag LOW "SSH PasswordAuthentication yes"
  MA=$(echo "$T" | awk '/^maxauthtries/{print $2}'); [ "${MA:-6}" -gt 4 ] && flag LOW "SSH MaxAuthTries $MA"
  echo "$T" | grep -qi '^x11forwarding yes' && flag LOW "SSH X11Forwarding yes"
  systemctl is-active --quiet ssh && flag INFO "sshd active"
fi

# ---------- MAC / logging / integrity ----------
run security.txt 'aa-status 2>&1 | head -20'
aa-status --enabled 2>/dev/null || flag MED "AppArmor not enabled"
run security.txt 'systemctl is-active auditd; auditctl -l 2>/dev/null'
systemctl is-active --quiet auditd || flag MED "auditd not running (no file-access audit trail)"
run security.txt 'grep -rhs "^Storage" /etc/systemd/journald.conf /etc/systemd/journald.conf.d/; ls -ld /var/log/journal'
grep -rqsE '^Storage=(volatile|none)' /etc/systemd/journald.conf /etc/systemd/journald.conf.d/ && flag MED "journald Storage is volatile/none (logs lost on reboot)"
systemctl is-active --quiet rsyslog || flag LOW "rsyslog not running"
command -v aide >/dev/null || flag LOW "No file-integrity tool (AIDE) installed"
run security.txt 'cat /etc/ld.so.preload 2>/dev/null'
[ -s /etc/ld.so.preload ] && flag HIGH "/etc/ld.so.preload is non-empty"
echo "$PATH" | tr ':' '\n' | while read -r p; do [ -d "$p" ] && [ ! -L "$p" ] && [ "$(stat -c %A "$p" | cut -c9)" = w ] && flag HIGH "World-writable dir in root PATH: $p"; done

# ---------- Kernel hardening ----------
run kernel.txt 'sysctl kernel.randomize_va_space fs.protected_symlinks fs.protected_hardlinks fs.suid_dumpable kernel.kptr_restrict kernel.dmesg_restrict kernel.yama.ptrace_scope net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects kernel.unprivileged_bpf_disabled'
chk(){ v=$(sysctl -n "$1" 2>/dev/null); [ "$v" != "$2" ] && flag "$3" "sysctl $1=$v (expected $2)"; }
chk kernel.randomize_va_space 2 HIGH
chk fs.protected_symlinks 1 MED
chk fs.protected_hardlinks 1 MED
chk fs.suid_dumpable 0 LOW
chk kernel.kptr_restrict 1 LOW
chk kernel.dmesg_restrict 1 LOW
chk net.ipv4.ip_forward 0 LOW
run kernel.txt 'grep -rsv "^#" /etc/sysctl.conf /etc/sysctl.d/ | grep -v ":$"'

# ---------- Updates ----------
run updates.txt 'apt-get -s -o Debug::NoLocking=1 upgrade | grep ^Inst'
NU=$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep -c '^Inst'); NS=$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep '^Inst' | grep -ci security)
[ "$NU" -gt 0 ] && flag MED "Pending upgrades (from cached lists): $NU total, $NS security"
grep -q 'oracular' /etc/os-release && flag MED "Ubuntu 24.10 (oracular) is end-of-life (July 2025): no more security updates"

# ---------- Integrity snapshot of critical files ----------
sha256sum /etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/sudoers.d/* /etc/ssh/sshd_config /etc/crontab /etc/cron.d/* 2>/dev/null > "$OUT/hashes.sha256"

echo "-----"
echo "Counts: HIGH=$(grep -c '^\[HIGH' "$F") MED=$(grep -c '^\[MED' "$F") LOW=$(grep -c '^\[LOW' "$F")" | tee -a "$F"
echo "Evidence in $OUT  -  view with: less $F"
