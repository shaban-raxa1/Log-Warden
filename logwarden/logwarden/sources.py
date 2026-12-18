"""Log sources: follow a file across rotation, or stream from journald."""

import os
import shutil
import subprocess
import time


def follow_file(path, from_start=False, poll=0.5, stop=None):
    """Yield new lines from path forever, reopening when the file is rotated or truncated."""
    fh = None
    inode = None
    while not (stop and stop.is_set()):
        if fh is None:
            try:
                fh = open(path, "r", encoding="utf-8", errors="replace")
                inode = os.fstat(fh.fileno()).st_ino
                if not from_start:
                    fh.seek(0, os.SEEK_END)
                from_start = True   # after a rotation, read the new file from the start
            except FileNotFoundError:
                time.sleep(poll)
                continue
        line = fh.readline()
        if line:
            yield line
            continue
        time.sleep(poll)
        try:
            st = os.stat(path)
            if st.st_ino != inode or st.st_size < fh.tell():
                fh.close()
                fh = None
        except FileNotFoundError:
            fh.close()
            fh = None


def follow_journal(stop=None):
    """Stream auth/authpriv messages from journald in short-iso format."""
    jc = shutil.which("journalctl")
    if not jc:
        raise RuntimeError("journalctl not found")
    # facility 4 = auth, 10 = authpriv; repeated matches on one field are OR-ed
    cmd = [jc, "-f", "-n", "0", "-o", "short-iso", "--no-pager", "SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
    try:
        for line in proc.stdout:
            if stop and stop.is_set():
                break
            if line.startswith("-- "):
                continue
            yield line
    finally:
        proc.terminate()


def choose(cfg):
    """Return (description, generator factory)."""
    src = cfg["source"]
    t = src.get("type", "auto")
    files = [f for f in src.get("files", []) if os.path.exists(f)]
    if t == "file" or (t == "auto" and files and _recent(files[0])):
        if not files:
            raise RuntimeError(f"none of {src.get('files')} exist")
        return f"file {files[0]}", lambda stop=None: follow_file(files[0], stop=stop)
    if t in ("journald", "auto"):
        if shutil.which("journalctl"):
            return "journald (auth, authpriv)", lambda stop=None: follow_journal(stop=stop)
        if files:
            return f"file {files[0]}", lambda stop=None: follow_file(files[0], stop=stop)
    raise RuntimeError("no usable log source: install rsyslog or run on a systemd host")


def _recent(path, days=7):
    try:
        return time.time() - os.path.getmtime(path) < days * 86400
    except OSError:
        return False
