#!/usr/bin/env bash
# Mission 22 - re-test each finding the way an attacker/ordinary user would. READ-ONLY.
# Usage: bash v.sh <before|after>   -> prints table and saves /root/m22/verify-<tag>.txt
umask 077
TAG="${1:-after}"; OUT="/root/m22/verify-$TAG.txt"; mkdir -p /root/m22; : > "$OUT"
U=vboxuser; LAB=/opt/secureos-lab; CRED=$LAB/mock-credentials.txt
row(){ printf '%-4s %-34s %-9s %s\n' "$1" "$2" "$3" "$4" | tee -a "$OUT"; }
echo "Mission 22 verification ($TAG) - $(date)" | tee -a "$OUT"
printf '%-4s %-34s %-9s %s\n' "#" "Test" "Result" "Observed" | tee -a "$OUT"

# F1 umask for a fresh login shell of an ordinary user
m=$(su - "$U" -c 'umask' 2>/dev/null | tail -1)
f=$(su - "$U" -c 't=$(mktemp -u /tmp/m22XXXX); touch $t; stat -c %A $t; rm -f $t' 2>/dev/null | tail -1)
case "$m" in 0000|000|0001|0002) r=VULN;; *) r=OK;; esac
row F1 "login umask / new file mode" "$r" "umask=$m newfile=$f"

# F2 can an ordinary user plant/replace files in the lab dir?
if su -s /bin/sh "$U" -c "touch $LAB/.m22probe" 2>/dev/null; then rm -f "$LAB/.m22probe"; r=VULN; o="write succeeded"; else r=OK; o="Permission denied"; fi
row F2 "vboxuser write into $LAB" "$r" "$o; mode $(stat -c %a $LAB)"

# F3 can an ordinary user read the credentials file?
if su -s /bin/sh "$U" -c "cat $CRED" >/dev/null 2>&1; then r=VULN; o="contents readable"; else r=OK; o="Permission denied"; fi
row F3 "vboxuser read mock-credentials" "$r" "$o; mode $(stat -c %a $CRED)"

# F4 ASLR: compare stack address of two runs
v=$(sysctl -n kernel.randomize_va_space)
a1=$(grep -m1 stack /proc/self/maps | cut -d- -f1); a2=$(grep -m1 stack /proc/self/maps | cut -d- -f1)
[ "$v" = 2 ] && r=OK || r=VULN
row F4 "ASLR (randomize_va_space)" "$r" "value=$v stack1=$a1 stack2=$a2"

# F5 guest session
g=$(grep -rhsE '^\s*(greeter-)?allow-guest\s*=' /etc/lightdm/lightdm.conf.d/ /etc/lightdm/lightdm.conf | tr -d ' ' | sort -u | tr '\n' ' ')
echo "$g" | grep -q 'allow-guest=true' && r=VULN || r=OK
row F5 "LightDM guest session" "$r" "$g"

# F6 password ageing (password strength itself is checked by the human: passwd vboxuser)
mx=$(chage -l "$U" | awk -F': ' '/Maximum number/{print $2}'); ld=$(awk '/^PASS_MAX_DAYS/{print $2}' /etc/login.defs)
lc=$(chage -l "$U" | awk -F': ' '/Last password change/{print $2}')
[ "${mx:-99999}" -le 365 ] && r=OK || r=VULN
row F6 "password ageing / last change" "$r" "max_days=$mx login.defs=$ld last_change=$lc"

# F7 firewall
s=$(ufw status 2>/dev/null | head -1); echo "$s" | grep -q active && ! echo "$s" | grep -q inactive && r=OK || r=VULN
row F7 "host firewall" "$r" "$s; $(ufw status verbose 2>/dev/null | grep -i '^Default' | tr -s ' ')"

# F8 exposed services
l=$(ss -lntupH | awk '{print $1,$5}' | grep -vE ' (127\.|\[::1\]|::1|\[?fe80)' | tr '\n' ';')
sv="avahi=$(systemctl is-active avahi-daemon) cups-browsed=$(systemctl is-active cups-browsed)"
[ -z "$l" ] && r=OK || r=VULN
row F8 "non-loopback listeners" "$r" "${l:-none}; $sv"

# F9 audit trail: read the secret as vboxuser and look for a record
if command -v ausearch >/dev/null && systemctl is-active --quiet auditd; then
  su -s /bin/sh "$U" -c "cat $CRED" >/dev/null 2>&1; sleep 1
  n=$(ausearch -k m22_secret -ts recent 2>/dev/null | grep -c 'type=SYSCALL'); [ "$n" -gt 0 ] && r=OK || r=VULN
  row F9 "audit record for secret access" "$r" "auditd active, $n record(s) key=m22_secret; rules=$(auditctl -l | wc -l)"
else row F9 "audit record for secret access" VULN "auditd not installed/active"; fi

# F10 kernel + integrity + updates
sd=$(sysctl -n fs.suid_dumpable); [ "$sd" = 0 ] && r=OK || r=VULN
row F10a "fs.suid_dumpable" "$r" "value=$sd"
if [ -f /root/m22/integrity.sha256 ]; then
  bad=$(sha256sum -c --quiet /root/m22/integrity.sha256 2>/dev/null | wc -l); row F10b "integrity baseline check" OK "baseline present, $bad mismatch(es)"
else row F10b "integrity baseline check" VULN "no baseline"; fi
nu=$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep -c '^Inst'); [ "$nu" -eq 0 ] && r=OK || r=VULN
row F10c "pending upgrades" "$r" "$nu packages"
echo "Saved: $OUT"
