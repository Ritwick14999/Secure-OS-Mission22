#!/usr/bin/env bash
# SECURELAB optional part: xv6-riscv on QEMU + two security experiments.
# Run as root from the M22 CD:  bash /mnt/t/xv6.sh
# Builds two copies in /home/vboxuser:
#   xv6-original   = MIT xv6 + the peek test program (vulnerable kill)
#   xv6-securelab  = same + kill() least-privilege fix
set -e
U=${XV6_USER:-vboxuser}; H=$(getent passwd "$U" | cut -d: -f6); CD=$(cd "$(dirname "$0")" && pwd)
COMMIT=fa2ddcb   # xv6-riscv commit these patches were tested on
echo "== installing QEMU + RISC-V cross compiler (apt)"
DEBIAN_FRONTEND=noninteractive apt-get install -y -q qemu-system-misc gcc-riscv64-linux-gnu binutils-riscv64-linux-gnu make git >/tmp/xv6-apt.log 2>&1 \
  || { apt-get update -q >>/tmp/xv6-apt.log 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y -q qemu-system-misc gcc-riscv64-linux-gnu binutils-riscv64-linux-gnu make git >>/tmp/xv6-apt.log 2>&1; }
qemu-system-riscv64 --version | head -1; riscv64-linux-gnu-gcc --version | head -1
cp "$CD/peek.patch" "$CD/killfix.patch" /tmp/ && chmod 644 /tmp/peek.patch /tmp/killfix.patch
su - "$U" -s /bin/bash -c "
set -e
cd \"$H\"
[ -d xv6-original ] || git clone -q https://github.com/mit-pdos/xv6-riscv.git xv6-original
cd xv6-original && git checkout -q $COMMIT && git apply /tmp/peek.patch && cd ..
[ -d xv6-securelab ] || git clone -q xv6-original xv6-securelab
cd xv6-securelab && git checkout -q $COMMIT && git apply /tmp/peek.patch /tmp/killfix.patch && cd ..
for d in xv6-original xv6-securelab; do echo \"== building \$d\"; make -C \$d -j\$(nproc) kernel/kernel fs.img >/tmp/\$d-build.log 2>&1 && echo \"   ok\"; done
"
cat <<EOF

Done. To run (as $U, not root):
  cd ~/xv6-original  && make qemu     # vulnerable kernel
  cd ~/xv6-securelab && make qemu     # fixed kernel
At the xv6 \$ prompt try:   peek     then   kill 1
Quit QEMU with:  Ctrl-a  then  x
EOF
