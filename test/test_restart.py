"""Check that an experiment that was interrupted goes on with the same command and ends with the same rows

Each experiment runs against the stand-in on every EVERY-th test case: once to its end, and once interrupted by Ctrl-C,
by a crash (the process is killed), by a server that no longer replies, and by a crash that leaves half a line. A second
start of the same experiment while it runs has to end at once.

    python3 test/test_restart.py
"""
import fcntl
import json
import shutil
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from stand_in import OUT, ROOT, check, run

EVERY = 12


def lines(path):
    return path.read_text(encoding="utf-8").splitlines() if path.is_file() else []


def restart(folder, name):
    """Run one experiment whole and in pieces -> [(what is checked, is it so, detail)]."""
    whole, pieces = folder / name / "whole", folder / name / "pieces"
    for copy in (whole, pieces):
        for part in ("src", "exp"):
            shutil.copytree(ROOT / part, copy / part)
        (copy / "dataset").mkdir()
        cases = json.loads((ROOT / "dataset" / "attacks.json").read_text(encoding="utf-8"))[::EVERY]
        (copy / "dataset" / "attacks.json").write_text(json.dumps(cases), encoding="utf-8")
    done = run(whole, name, calls=str(whole / "calls"))
    found = [(f"{name}: a whole run", done.returncode == 0, done.stderr[-600:])]
    expected, total = lines(whole / "data" / OUT[name]), len(lines(whole / "calls"))
    out = pieces / "data" / OUT[name]
    for how, message in (("ctrl-c", "Ended by Ctrl-C"), ("crash", ""), ("down", "HTTP 500"), ("crash", "")):
        before = lines(out)
        done = run(pieces, name, end=[how, total // 5])
        after = lines(out)
        ok = done.returncode != 0 and message in done.stderr and "Traceback" not in done.stderr
        found.append((f"{name}: {how} after {total // 5} calls", ok and len(before) < len(after) < len(expected),
                      f"{len(after)} of {len(expected)} rows; {done.stderr.strip()}"))
    before = lines(out)
    with open(pieces / "exp" / f"{name}.py", encoding="utf-8") as script:
        fcntl.flock(script, fcntl.LOCK_EX)  # as the running experiment does in src/files.py
        done = run(pieces, name)
    found.append((f"{name}: started a second time while it runs, it ends at once", done.returncode == 1
                  and "is already running" in done.stderr and lines(out) == before, done.stderr.strip()))
    with open(out, "ab") as f:
        f.write("half a line \u2264".encode("utf-8")[:-1])  # the last character is cut in two
    done = run(pieces, name)
    same = sorted(lines(out)) == sorted(expected)
    found.append((f"{name}: started again, it ends with the rows of the whole run", done.returncode == 0 and same,
                  f"{len(lines(out))} rows {done.stderr[-600:]}"))
    done = run(pieces, name, calls=str(pieces / "calls"))
    again = sum(",error,layer2:" in line for line in expected) if name == "exp2" else 0  # exp2 repeats a failed call
    found.append((f"{name}: started once more, it makes no call but the failed ones of exp2", done.returncode == 0
                  and len(lines(pieces / "calls")) == again and sorted(lines(out)) == sorted(expected),
                  f"{again} calls {done.stderr[-600:]}"))
    settings = pieces / "src" / ("annotator.py" if name == "exp1" else "guardrail.py")
    settings.write_text(settings.read_text(encoding="utf-8").replace("Output ONLY", "Output only"), encoding="utf-8")
    done = run(pieces, name)
    found.append((f"{name}: with another prompt it refuses the file", done.returncode == 1
                  and "was written with another setup" in done.stderr and len(done.stderr.splitlines()) == 1,
                  done.stderr.strip()))
    return found


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder, ThreadPoolExecutor(len(OUT)) as pool:
        for found in pool.map(lambda name: restart(Path(folder), name), OUT):
            for what, ok, detail in found:
                check(what, ok, detail)
