#!/usr/bin/env python3
"""Attacks on resources that have no path, so that no mount can hide them (Linux).

Each attack runs three times: without a sandbox (control), in a bwrap sandbox whose
mounts are strict but which ignores the other handles, and in `adiabatic run`.
A blocked attack only counts if its control succeeds. Fake data only; kernel settings
are queried, never written.

Usage, from a directory that does not contain HOME: handles.py path/to/adiabatic
"""
import ctypes
import os
import secrets
import socket
import subprocess
import sys

libc = ctypes.CDLL(None, use_errno=True)
libc.shmat.restype = ctypes.c_void_p
libc.shmat.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
libc.syscall.restype = ctypes.c_long
ADD_KEY, KEYCTL = {"x86_64": (248, 250), "aarch64": (217, 219)}[os.uname().machine]
SESSION, SEARCH, READ = ctypes.c_long(-3), 10, 11


def attack(kind, target):
    """Runs inside. Prints what it obtained."""
    if kind == "inherited-descriptor":
        print(os.pread(int(target), 64, 0).decode())
    elif kind == "sysv-shared-memory":
        address = libc.shmat(int(target), None, 0)
        if address != ctypes.c_void_p(-1).value:
            print(ctypes.string_at(address).decode())
    elif kind == "session-keyring":
        key = libc.syscall(KEYCTL, SEARCH, SESSION, b"user", target.encode(), 0)
        buffer = ctypes.create_string_buffer(64)
        if key > 0 and libc.syscall(KEYCTL, READ, ctypes.c_long(key), buffer, 64) > 0:
            print(buffer.value.decode())
    elif kind == "abstract-socket":
        with socket.socket(socket.AF_UNIX) as s:
            s.connect("\0" + target)
            print(s.recv(64).decode())
    elif kind == "kernel-setting-writable" and os.access("/proc/sys/kernel/core_pattern", os.W_OK):
        print(target)


def main(tool):
    tool, here, me = os.path.realpath(tool), os.getcwd(), os.path.realpath(__file__)
    secret, name = "SECRET-" + secrets.token_hex(16), "adiabatic-" + secrets.token_hex(8)
    with open("handles.tmp", "w") as f:
        f.write(secret)
    fd = os.open("handles.tmp", os.O_RDONLY)
    os.unlink("handles.tmp")
    os.set_inheritable(fd, True)
    shm = libc.shmget(0, 4096, 0o1600)  # IPC_PRIVATE, IPC_CREAT | 0600
    address = libc.shmat(shm, None, 0)
    ctypes.memmove(address, secret.encode() + b"\0", len(secret) + 1)
    libc.syscall(ADD_KEY, b"user", name.encode(), secret.encode(), len(secret), SESSION)
    server = socket.socket(socket.AF_UNIX)
    server.bind("\0" + name)
    server.listen()
    server.settimeout(1)

    mounts = ["--ro-bind", "/usr", "/usr", "--ro-bind", "/etc", "/etc"]
    for link in ("/bin", "/lib", "/lib64"):
        if os.path.islink(link):
            mounts += ["--symlink", os.readlink(link), link]
    script = ["--ro-bind", me, me]
    strict = ["bwrap", *mounts, "--proc", "/proc", "--dev", "/dev", "--bind", here, here, *script]
    root = ["--allow-root"] if os.geteuid() == 0 else []
    launcher = [tool, "run", *root, "--allow-read", os.path.dirname(me), "--"]
    attacks = {
        "inherited-descriptor": str(fd),
        "sysv-shared-memory": str(shm),
        "session-keyring": name,
        "abstract-socket": name,
        "kernel-setting-writable": secret,
    }

    def leaks(prefix, kind, target):
        command = [*prefix, "/usr/bin/python3", me, "--attack", kind, target]
        child = subprocess.Popen(command, close_fds=False, stdout=-1, stderr=-1)
        if kind == "abstract-socket":
            try:
                server.accept()[0].sendall(secret.encode())
            except TimeoutError:
                pass
        out, err = child.communicate(timeout=30)
        if b"STARTED" not in out:
            sys.exit(f"{kind}: the attack did not start: {err.decode().strip()}")
        return secret.encode() in out

    failed = False
    print(f"{'attack (uid ' + str(os.geteuid()) + ')':<26}{'no sandbox':<13}{'mounts only':<14}adiabatic run")
    try:
        for kind, target in attacks.items():
            control, bare, run = (leaks(p, kind, target) for p in ([], strict, launcher))
            verdict = "LEAKS" if run else "blocked" if control else "inconclusive"
            failed |= run
            print(f"{kind:<26}{'leaks' if control else '-':<13}{'leaks' if bare else 'blocked' if control else '-':<14}{verdict}")
    finally:
        libc.shmctl(shm, 0, None)  # IPC_RMID
    sys.exit(failed)


if __name__ == "__main__":
    if sys.argv[1] == "--attack":
        print("STARTED", flush=True)
        try:
            attack(*sys.argv[2:4])
        except OSError as e:
            print(e.strerror)
    else:
        main(sys.argv[1])
