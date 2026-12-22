#!/usr/bin/env bash
# Atomic test - rule 882baeaf-a0b5-4174-93de-10ac932900be
#   "Fileless Execution From Memory File Descriptor (Linux)"
#
# Copies /bin/true into an anonymous memfd and executes it via /proc/self/fd.
set -u
python3 - <<'PY'
import os
fd = os.memfd_create("rustinel-atomic", 0)
with open("/bin/true", "rb") as src:
    os.write(fd, src.read())
os.lseek(fd, 0, os.SEEK_SET)
pid = os.fork()
if pid == 0:
    os.execve(f"/proc/self/fd/{fd}", ["rustinel-memfd-atomic"], os.environ)
else:
    os.waitpid(pid, 0)
    os.close(fd)
PY
exit 0
