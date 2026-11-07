#!/usr/bin/env bash
# Host-side boot test: throwaway ESP disk image -> OVMF -> GRUB -> kernel -> init, then logs in over serial (and ssh
# when the rootfs ships it). Needs qemu-system-x86_64, OVMF, mtools, sgdisk, KVM, python3, ssh.
# Usage: tools/boot-test.sh <boot dir with bzImage grubx64.efi initramfs.cpio.zst>
set -euo pipefail
B=$(realpath "${1:?boot dir}"); T=$(mktemp -d); QPID=
OVMF=/usr/share/edk2/ovmf/OVMF_CODE.fd VARS=/usr/share/edk2/ovmf/OVMF_VARS.fd SSHPORT=${SSHPORT:-2222}
cleanup() { [[ -n $QPID ]] && kill "$QPID" 2>/dev/null || true; rm -rf "$T"; }; trap cleanup EXIT
pass() { echo "PASS: $*"; }; fail() { echo "FAIL: $*"; echo "--- serial log tail ---"; tail -30 "$T/serial.log" 2>/dev/null || true; exit 1; }

# waitfor <regex> <seconds>: poll the serial log
waitfor() { for ((i = 0; i < $2 * 5; i++)); do grep -aqE "$1" "$T/serial.log" 2>/dev/null && return 0; sleep 0.2; done; return 1; }
# serial_send <text>: type into the guest's serial console (stay connected: QEMU drops unread input on close)
serial_send() { python3 -c 'import socket,sys,time; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode()); time.sleep(1.5); s.close()' "$T/ser.sock" "$1"; }

# ESP: GPT with one FAT32 partition holding the bootloader, kernel, initramfs and an optional cmdline.cfg
mkdir "$T/esp"; cp "$B/grubx64.efi" "$T/esp/BOOTX64.EFI"
[[ -n ${NOS_IP:-} ]] && echo "set extra=\"nos.ip=$NOS_IP\"" > "$T/esp/cmdline.cfg"
truncate -s 60M "$T/esp.img"; mkfs.fat -F 32 -n NOSESP "$T/esp.img" >/dev/null
mmd -i "$T/esp.img" ::/EFI ::/EFI/BOOT
mcopy -i "$T/esp.img" "$T/esp/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$T/esp.img" "$B/bzImage" "$B/initramfs.cpio.zst" ::/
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

waitfor 'Linux version|Booting' 60 && pass "kernel started (GRUB loaded it over serial)" || fail "no kernel output on serial"
waitfor 'nos-init: ready' 60 && pass "init is up" || fail "init never became ready"
waitfor 'bash-[0-9.]+#' 30 && pass "login program on ttyS0" || fail "no bash prompt on serial"
serial_send $'echo SERIAL-$((6*7))\n'
waitfor '^SERIAL-42' 10 && pass "serial login runs commands" || fail "serial command did not run"

if [[ -n ${NOS_TEST_SSH:-} ]]; then : ; fi   # ssh checks are added with the sshd step

serial_send $'kill -USR2 1\n'
for ((i = 0; i < 100; i++)); do kill -0 "$QPID" 2>/dev/null || break; sleep 0.2; done
if kill -0 "$QPID" 2>/dev/null; then fail "poweroff via SIGUSR2 did not stop the VM"; else QPID=; pass "poweroff (SIGUSR2) stops the VM"; fi
echo "boot-test: OK"
