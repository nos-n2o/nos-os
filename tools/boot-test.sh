#!/usr/bin/env bash
# Host-side boot test: throwaway ESP disk -> OVMF -> GRUB -> kernel -> init; serial login; ssh by key and password.
# Two boots: (1) no network config: ssh must NOT be reachable; (2) nos.ip= on the cmdline: ssh works.
# Needs qemu-system-x86_64, OVMF, mtools, sgdisk, KVM, python3, ssh, mkpasswd, docker (builds a test rootfs with throwaway credentials).
# Usage: tools/boot-test.sh <boot dir with bzImage grubx64.efi>   (run from the repo root)
set -euo pipefail
B=$(realpath "${1:?boot dir}"); R=$(pwd); T=$(mktemp -d); QPID=
OVMF=/usr/share/edk2/ovmf/OVMF_CODE.fd VARS=/usr/share/edk2/ovmf/OVMF_VARS.fd SSHPORT=${SSHPORT:-2222}
cleanup() { [[ -n $QPID ]] && kill "$QPID" 2>/dev/null || true; rm -rf "$T" "$R/out/test-rootfs"; }; trap cleanup EXIT
pass() { echo "PASS: $*"; }; fail() { echo "FAIL: $*"; echo "--- serial log tail ---"; tail -30 "$T/serial.log" 2>/dev/null || true; exit 1; }
waitfor() { for ((i = 0; i < $2 * 5; i++)); do grep -aqE "$1" "$T/serial.log" 2>/dev/null && return 0; sleep 0.2; done; return 1; }
# serial_send <text>: type into the guest console; stay connected, QEMU drops unread input on close
serial_send() { python3 -c 'import socket,sys,time; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode()); time.sleep(1.5); s.close()' "$T/ser.sock" "$1"; }

# Throwaway credentials and a test rootfs that trusts them (never touches image/ or git)
mkdir "$T/creds"; ssh-keygen -q -t ed25519 -N '' -f "$T/creds/id"; cp "$T/creds/id.pub" "$T/creds/authorized_keys"
mkpasswd -m sha-512 -S saltsalt12345678 testpw > "$T/creds/root.hash"
printf '#!/bin/sh\necho "${ASKPASS_PW:-testpw}"\n' > "$T/askpass"; chmod +x "$T/askpass"
make rootfs OUT=out/test-rootfs CREDS="$T/creds" >/dev/null 2>&1 || { echo "FAIL: test rootfs build"; exit 1; }
INITRD=$R/out/test-rootfs/boot/initramfs.cpio.zst

SSHO=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -p "$SSHPORT" root@127.0.0.1)
boot_vm() { # boot_vm <extra cmdline or empty>
  rm -rf "$T/esp" "$T/serial.log" "$T/ser.sock"; mkdir "$T/esp"
  [[ -n $1 ]] && echo "set extra=\"$1\"" > "$T/esp/cmdline.cfg"
  truncate -s 60M "$T/esp.img"; mkfs.fat -F 32 -n NOSESP "$T/esp.img" >/dev/null
  mmd -i "$T/esp.img" ::/EFI ::/EFI/BOOT
  mcopy -i "$T/esp.img" "$B/grubx64.efi" ::/EFI/BOOT/BOOTX64.EFI
  mcopy -i "$T/esp.img" "$B/bzImage" "$INITRD" ::/
  [[ -f $T/esp/cmdline.cfg ]] && mcopy -i "$T/esp.img" "$T/esp/cmdline.cfg" ::/
  truncate -s 64M "$T/disk.img"; sgdisk -o -n1:2048:+60M -t1:ef00 "$T/disk.img" >/dev/null
  dd if="$T/esp.img" of="$T/disk.img" bs=512 seek=2048 conv=notrunc status=none
  cp "$VARS" "$T/vars.fd"
  qemu-system-x86_64 -machine q35 -enable-kvm -cpu host -m 512 -display none -no-reboot \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF" -drive if=pflash,format=raw,file="$T/vars.fd" \
    -drive if=none,id=d0,format=raw,file="$T/disk.img" -device virtio-blk-pci,drive=d0 \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:$SSHPORT-:22 -device virtio-net-pci,netdev=n0 -device virtio-rng-pci \
    -chardev socket,id=s0,path="$T/ser.sock",server=on,wait=off,logfile="$T/serial.log" -serial chardev:s0 &
  QPID=$!
  waitfor 'Linux version|Booting' 60 || fail "no kernel output on serial"
  waitfor 'nos-init: ready' 60 || fail "init never became ready"
  waitfor 'bash-[0-9.]+#' 30 || fail "no bash prompt on serial"
}
poweroff_vm() {
  serial_send $'kill -USR2 1\n'
  for ((i = 0; i < 100; i++)); do kill -0 "$QPID" 2>/dev/null || break; sleep 0.2; done
  if kill -0 "$QPID" 2>/dev/null; then fail "poweroff via SIGUSR2 did not stop the VM"; fi; QPID=
}

echo "== boot 1: default cmdline (no network config)"
boot_vm ""
pass "GRUB -> kernel -> init -> login program on ttyS0"
serial_send $'echo SERIAL-$((6*7))\n'
waitfor '^SERIAL-42' 10 && pass "serial login runs commands" || fail "serial command did not run"
if ssh "${SSHO[@]}" -o BatchMode=yes -i "$T/creds/id" true 2>/dev/null; then fail "ssh reachable although no IP was configured"; else pass "ssh not reachable without nos.ip="; fi
poweroff_vm; pass "poweroff (SIGUSR2) stops the VM"

echo "== boot 2: nos.ip=10.0.2.15/24"
boot_vm "nos.ip=10.0.2.15/24"
ok=; for ((i = 0; i < 60; i++)); do
  out=$(ssh "${SSHO[@]}" -o BatchMode=yes -i "$T/creds/id" 'echo SSH-$((6*7))' 2>/dev/null) && { ok=1; break; }; sleep 1; done
[[ $ok && $out == SSH-42 ]] && pass "ssh public key login" || fail "ssh key login failed"
pw() { SSH_ASKPASS="$T/askpass" SSH_ASKPASS_REQUIRE=force ASKPASS_PW=$1 ssh "${SSHO[@]}" -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 'echo PW-$((6*7))' 2>/dev/null; }
[[ $(pw testpw) == PW-42 ]] && pass "ssh password login" || fail "ssh password login failed"
[[ $(pw wrong || true) != PW-42 ]] && pass "wrong password rejected" || fail "wrong password accepted"
if ssh "${SSHO[@]}" -o BatchMode=yes -i "$T/creds/id" -W 127.0.0.1:22 </dev/null >/dev/null 2>&1; then fail "tcp forwarding allowed"; else pass "tcp forwarding refused by sshd config"; fi
poweroff_vm; pass "poweroff stops the VM"
echo "boot-test: OK"
