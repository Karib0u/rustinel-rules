#!/usr/bin/env bash
# Atomic test - rule c908a9ea-d424-415b-acc5-5b9ec3c26628
#   "Execution of an Unlinked or Deleted Binary (Linux)"
#
# Copies /bin/true to a temporary file, unlinks it while keeping an open fd,
# and executes the unlinked file with fexecve.
set -u
python3 - <<'PY'
import os, shutil, tempfile
fd_tmp, path = tempfile.mkstemp(prefix="rustinel-unlinked-")
os.close(fd_tmp)
shutil.copyfile("/bin/true", path)
os.chmod(path, 0o755)
fd = os.open(path, os.O_RDONLY)
os.unlink(path)
pid = os.fork()
if pid == 0:
    os.execve(fd, ["rustinel-unlinked-atomic"], os.environ)
else:
    os.waitpid(pid, 0)
    os.close(fd)
PY
exit 0
