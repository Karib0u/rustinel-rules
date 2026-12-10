#!/usr/bin/env bash
# Atomic test - rule 67939867-7f50-4c9c-a51f-143ffdcc3c69
#   "Linux eBPF Sensor Unload or Rustinel Service Tampering"  (process_creation)
#
# Invokes `systemctl stop rustinel.service` (which fails harmlessly because the
# atomic harness runs Rustinel in the foreground rather than as a systemd unit).
set -u
systemctl stop rustinel.service >/dev/null 2>&1 || true
sleep 2
exit 0
