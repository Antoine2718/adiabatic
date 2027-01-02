#!/usr/bin/env python3
"""Tries to refute the sensor of `adiabatic observe`.

A script makes random accesses, in many ways, to a tree it knows. The sensor must report
every one (nothing missed) and no file that was never touched (nothing invented).

Usage: falsify_sensor.py path/to/adiabatic [rounds] [seed]
"""
import json
import os
import random
import subprocess
import sys
import tempfile

WORKER = r'''
import json, os, subprocess, sys, threading
steps, here = json.load(open(sys.argv[1])), os.getcwd()
def act(how, d, base, name):
    path = os.path.join(d, name)
    if how == "open": open(path, "rb").close()
    elif how == "absolute": os.stat(os.path.join(here, path))
    elif how == "dotdot": os.stat(os.path.join(d, "..", base, name))
    elif how == "dirfd":
        fd = os.open(d, os.O_RDONLY)
        try: os.close(os.open(name, os.O_RDONLY, dir_fd=fd))
        finally: os.close(fd)
    elif how == "access": os.access(path, os.R_OK)
    elif how == "list": os.listdir(d)
    elif how == "child": subprocess.run(["cat", name], cwd=d, stdout=-3, stderr=-3)
    elif how == "shell": subprocess.run(["sh", "-c", 'cd "$0" && cat < "$1"', d, name], stdout=-3, stderr=-3)
    elif how == "thread":
        t = threading.Thread(target=lambda: os.path.exists(path)); t.start(); t.join()
    elif how == "fork":
        pid = os.fork()
        if pid == 0: os.chdir(d); os.path.exists(name); os._exit(0)
        os.waitpid(pid, 0)
    elif how == "chdir":
        back = os.open(".", os.O_RDONLY); os.chdir(d); os.path.exists(name); os.fchdir(back); os.close(back)
for step in steps:
    try: act(*step)
    except OSError: pass
'''
WAYS = "open absolute dotdot dirfd access list child shell thread fork chdir".split()
POLICY = '''policy "s" { filesystem { write "./tree" } domains { domain d { authority: run_code } }
readers { reader r in d reads "./tree" interprets executable } }'''


def main(tool, rounds=60, seed=1):
    tool, rng, accesses = os.path.realpath(tool), random.Random(seed), 0
    with tempfile.TemporaryDirectory() as root:
        root = os.path.realpath(root)
        project = os.path.join(root, "p")
        os.makedirs(os.path.join(root, "home"))
        dirs = ["tree", "tree/a", "tree/a/b", "tree/sp ace", "tree/é\"q", "tree/c<d>"]
        names = ["x", "y, z)", "ünï", "it's", "new\nline", "back\\slash"]
        for d in dirs:
            os.makedirs(os.path.join(project, d))
            for n in names:
                open(os.path.join(project, d, n), "w").close()
        os.symlink("tree/a", os.path.join(project, "alias"))
        os.symlink("../a/b", os.path.join(project, "tree/sp ace/inner"))
        os.symlink("a/x", os.path.join(project, "tree/file"))
        open(os.path.join(project, "p.adia"), "w").write(POLICY)
        open(os.path.join(root, "w.py"), "w").write(WORKER)
        places = dirs + ["alias", "alias/b", "tree/sp ace/inner"]
        # Computed here, so that it leaves no trace in the observed process.
        def real(path):
            return os.path.relpath(os.path.realpath(os.path.join(project, path)), project)

        for turn in range(rounds):
            steps = []
            for _ in range(12):
                place = rng.choice(places)
                name = rng.choice(names + ["missing", f"gone{turn}"])
                steps.append((rng.choice(WAYS), place, os.path.basename(real(place)), name))
            steps.append(("open", "tree", "", "file"))
            plan, out = os.path.join(root, "plan"), os.path.join(root, "out")
            json.dump(steps, open(plan, "w"))
            command = [tool, "observe", "p.adia", "--json", out, "--", sys.executable, "-B", "-I"]
            subprocess.run(
                [*command, os.path.join(root, "w.py"), plan],
                cwd=project, env={**os.environ, "HOME": os.path.join(root, "home")},
                stderr=subprocess.DEVNULL,
            )
            expected = {real(d if how == "list" else os.path.join(d, n)) for how, d, _, n in steps}
            report = json.load(open(out))
            found = {os.path.normpath(e["path"]) for e in report["observed"]}
            # Entering a directory and following a link are accesses too.
            around = {real(d) for _, d, _, _ in steps} | {"tree/file", "tree/sp ace/inner"}
            missed, extra = expected - found, found - expected - around
            accesses += len(expected)
            if missed or extra or report["open"]:
                print("COUNTEREXAMPLE", "missed", missed, "invented", extra, "open", report["open"])
                print("  steps", steps)
                sys.exit(1)
    print(f"{rounds} rounds, {accesses} distinct accesses: none missed, none invented")


if __name__ == "__main__":
    main(sys.argv[1], *map(int, sys.argv[2:]))
