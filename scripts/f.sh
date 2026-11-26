#!/usr/bin/env bash
# Mission 22 - apply ONE control per call. Every change: backup + entry in /root/m22/changes.log (what / why / undo).
# Usage: bash f.sh <action>     actions: umask labdir creds aslr guest ageing firewall services auditd sysctl integrity updates all
umask 077
B=/root/m22/backup; LOG=/root/m22/changes.log; mkdir -p "$B"
LAB=/opt/secureos-lab; CRED=$LAB/mock-credentials.txt; U=vboxuser
log(){ printf '%s | %-9s | WHAT: %s | WHY: %s | UNDO: %s\n' "$(date '+%F %T')" "$1" "$2" "$3" "$4" | tee -a "$LOG"; }
bk(){ [ -e "$1" ] && cp -a "$1" "$B/$(echo "$1" | tr / _).$(date +%s)"; }
show(){ echo "  -> $*"; }

do_umask(){
  f=/etc/profile.d/secureos-lab-umask.sh
  show "before: $(cat $f 2>/dev/null | grep -v '^#' | tr '\n' ' ')"
  bk "$f"; mv "$f" "$B/secureos-lab-umask.sh.disabled"
  echo 'umask 027' > /etc/profile.d/m22-umask.sh; chmod 644 /etc/profile.d/m22-umask.sh
  n=$(find /home/$U -xdev -perm -0002 ! -type l | wc -l); find /home/$U -xdev -perm -0002 ! -type l -exec chmod o-w {} +
  log F1 "removed $f (umask 000); added /etc/profile.d/m22-umask.sh (umask 027); removed o+w from $n files in /home/$U" \
      "umask 000 made every new file world-writable (integrity)" \
      "mv $B/secureos-lab-umask.sh.disabled $f; rm /etc/profile.d/m22-umask.sh"
  show "after: login umask = $(su - $U -c umask | tail -1)"
}
do_labdir(){
  show "before: $(stat -c '%A %U:%G' $LAB)"
  chown root:root "$LAB"; chmod 755 "$LAB"
  log F2 "chmod 755 $LAB (was 777, no sticky bit)" "any user could add/replace/delete lab files (integrity)" "chmod 777 $LAB"
  show "after: $(stat -c '%A %U:%G' $LAB)"
}
do_creds(){
  show "before: $(stat -c '%A %U:%G' $CRED)"
  chown root:root "$CRED"; chmod 600 "$CRED"
  log F3 "chmod 600 $CRED (was 644)" "credentials readable by every local user (confidentiality)" "chmod 644 $CRED"
  show "after: $(stat -c '%A %U:%G' $CRED)"
}
do_aslr(){
  f=/etc/sysctl.d/99-secureos-lab.conf; show "before: $(sysctl kernel.randomize_va_space)"
  bk "$f"; sed -i 's/^\s*kernel.randomize_va_space\s*=.*/kernel.randomize_va_space = 2/' "$f"
  sysctl -q -w kernel.randomize_va_space=2
  log F4 "set kernel.randomize_va_space=2 in $f and at runtime (was 0)" "ASLR off makes memory-corruption exploits reliable (isolation/memory protection)" \
      "sed -i 's/randomize_va_space = 2/randomize_va_space = 0/' $f; sysctl -w kernel.randomize_va_space=0"
  show "after: $(sysctl kernel.randomize_va_space)"
}
do_guest(){
  f=/etc/lightdm/lightdm.conf.d/91-arctica-greeter-guest-session.conf; show "before: $(grep -E 'allow-guest' $f | tr '\n' ' ')"
  bk "$f"; sed -i -E 's/^\s*(greeter-)?allow-guest\s*=\s*true/\1allow-guest=false/' "$f"
  log F5 "allow-guest=false, greeter-allow-guest=false in $f (applies at next LightDM restart/reboot)" \
      "unauthenticated guest login gives anyone a shell (authentication)" "restore $B/$(echo $f | tr / _).*"
  show "after: $(grep -E 'allow-guest' $f | tr '\n' ' ')"
}
do_ageing(){
  show "before: $(chage -l $U | grep -E 'Maximum')"
  bk /etc/login.defs
  sed -i -E 's/^PASS_MAX_DAYS\s+.*/PASS_MAX_DAYS\t90/; s/^PASS_MIN_DAYS\s+.*/PASS_MIN_DAYS\t1/; s/^PASS_WARN_AGE\s+.*/PASS_WARN_AGE\t14/' /etc/login.defs
  chage -M 90 -m 1 -W 14 "$U"
  log F6 "PASS_MAX_DAYS 90 in login.defs; chage -M 90 -m 1 -W 14 $U" "password never expired (authentication); weak password must ALSO be changed by the owner with: passwd $U" \
      "chage -M 99999 -m 0 -W 7 $U; restore login.defs from $B"
  show "after: $(chage -l $U | grep -E 'Maximum')"
  echo "  !! Now change the weak password yourself:  passwd $U   (use 12+ chars)"
}
do_firewall(){
  show "before: $(ufw status | head -1)"
  ufw --force reset >/dev/null; ufw default deny incoming >/dev/null; ufw default allow outgoing >/dev/null; ufw logging on >/dev/null; ufw --force enable >/dev/null
  log F7 "ufw enabled: default deny incoming, allow outgoing, logging on (no inbound services needed; sshd not installed)" \
      "no host firewall meant every listening port was reachable (attack surface)" "ufw disable"
  show "after: $(ufw status verbose | grep -E 'Status|Default' | tr '\n' ' ')"
}
do_services(){
  show "before: avahi=$(systemctl is-active avahi-daemon) cups-browsed=$(systemctl is-active cups-browsed)"
  systemctl disable --now avahi-daemon.socket avahi-daemon.service cups-browsed.service 2>&1 | grep -v Removed
  systemctl mask avahi-daemon.service avahi-daemon.socket cups-browsed.service >/dev/null 2>&1
  log F8 "disabled+masked avahi-daemon (0.0.0.0:5353/udp) and cups-browsed" "network-facing discovery services not needed on a lab VM (attack surface, least functionality)" \
      "systemctl unmask avahi-daemon.service avahi-daemon.socket cups-browsed.service; systemctl enable --now avahi-daemon cups-browsed"
  show "after: avahi=$(systemctl is-active avahi-daemon) cups-browsed=$(systemctl is-active cups-browsed); listeners: $(ss -lntupH | grep -vcE '127\.|::1|%lo')"
}
do_auditd(){
  command -v auditctl >/dev/null || { echo "  installing auditd (needs network)..."; DEBIAN_FRONTEND=noninteractive apt-get install -y -q auditd >/tmp/m22-apt.log 2>&1 || { echo "  apt failed, see /tmp/m22-apt.log"; return 1; }; }
  cat > /etc/audit/rules.d/m22.rules <<EOR
-w /etc/passwd -p wa -k m22_identity
-w /etc/shadow -p wa -k m22_identity
-w /etc/group -p wa -k m22_identity
-w /etc/sudoers -p wa -k m22_priv
-w /etc/sudoers.d/ -p wa -k m22_priv
-w /etc/profile.d/ -p wa -k m22_config
-w /etc/sysctl.d/ -p wa -k m22_config
-w /etc/lightdm/ -p wa -k m22_config
-w $CRED -p rwa -k m22_secret
-w $LAB -p wa -k m22_lab
EOR
  chmod 640 /etc/audit/rules.d/m22.rules; systemctl enable --now auditd >/dev/null 2>&1; augenrules --load >/dev/null 2>&1
  log F9 "installed auditd; watches on identity files, sudoers, profile.d, sysctl.d, lightdm, $LAB and read-watch on $CRED (/etc/audit/rules.d/m22.rules)" \
      "no record of who read/changed sensitive files (accountability/logging)" "rm /etc/audit/rules.d/m22.rules; augenrules --load; apt-get remove auditd"
  show "after: auditd=$(systemctl is-active auditd), $(auditctl -l | wc -l) rules"
}
do_sysctl(){
  show "before: $(sysctl fs.suid_dumpable)"
  printf 'fs.suid_dumpable = 0\nkernel.randomize_va_space = 2\n' > /etc/sysctl.d/99-zz-m22-hardening.conf; chmod 644 /etc/sysctl.d/99-zz-m22-hardening.conf
  sysctl -q --system
  log F10 "added /etc/sysctl.d/99-zz-m22-hardening.conf: fs.suid_dumpable=0 (+ASLR=2 pinned last)" "core dumps of SUID programs can leak root-owned memory" "rm /etc/sysctl.d/99-zz-m22-hardening.conf; sysctl --system"
  show "after: $(sysctl fs.suid_dumpable kernel.randomize_va_space | tr '\n' ' ')"
}
do_integrity(){
  ls /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d/* /etc/login.defs /etc/profile.d/*.sh /etc/sysctl.d/*.conf /etc/lightdm/lightdm.conf.d/*.conf /etc/crontab /etc/audit/rules.d/*.rules $CRED 2>/dev/null | xargs sha256sum > /root/m22/integrity.sha256
  chmod 600 /root/m22/integrity.sha256
  log F10 "SHA-256 baseline of $(wc -l < /root/m22/integrity.sha256) critical files -> /root/m22/integrity.sha256 (root-only). Check: sha256sum -c /root/m22/integrity.sha256" \
      "changes to critical files went undetected (integrity detection)" "rm /root/m22/integrity.sha256"
}
do_updates(){
  echo "  apt update + upgrade (may take several minutes)..."
  apt-get update -q >/tmp/m22-apt.log 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -q >>/tmp/m22-apt.log 2>&1
  log F10 "apt-get update && apt-get upgrade -y (see /tmp/m22-apt.log)" "missing patches leave known vulnerabilities open" "n/a (restore snapshot M22-ORIGINAL)"
  show "after: $(apt-get -s upgrade 2>/dev/null | grep -c '^Inst') pending"
}
case "$1" in
  all) for a in umask labdir creds aslr guest ageing firewall services auditd sysctl; do echo "=== $a"; do_$a; done ;;
  umask|labdir|creds|aslr|guest|ageing|firewall|services|auditd|sysctl|integrity|updates) do_$1 ;;
  *) echo "usage: bash f.sh <umask|labdir|creds|aslr|guest|ageing|firewall|services|auditd|sysctl|integrity|updates|all>";;
esac
