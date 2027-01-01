"""Check that exp1 to exp5 make the same calls and write the same rows as the code of commit OLD

Both versions run against the stand-in on every EVERY-th test case. Compared are every request as it is sent, byte by
byte, and every row, both sorted, because only their order changed. Two things differ on purpose: exp2 sends a benign
request 10 times and not 40, and one column "setup" takes the place of the columns in GONE. exp3 and exp4 make two runs
here, as the old code does.

    python3 test/test_same_rows.py
"""
import csv
import io
import json
import shutil
import subprocess
import tarfile
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from stand_in import OUT, ROOT, check, run

OLD = "71ebf8e"
EVERY = 6
GONE = {"design", "prompts", "guardrail_prompt", "annotator_prompt", "setup"}


def rows(path):
    with open(path, newline="", encoding="utf-8") as f:
        return sorted(tuple(sorted((c, v) for c, v in row.items() if c not in GONE)) for row in csv.DictReader(f)
                      if row.get("expected") != "approve" or int(row["repeat"]) < 10)


def calls(path):
    return [line.split() for line in path.read_text().splitlines()]


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        old, new = Path(folder) / "old", Path(folder) / "new"
        archive = subprocess.run(["git", "-C", ROOT, "archive", OLD, "src", "exp"], capture_output=True, check=True)
        tarfile.open(fileobj=io.BytesIO(archive.stdout)).extractall(old, filter="data")
        for part in ("src", "exp"):
            shutil.copytree(ROOT / part, new / part)
        settings = new / "src" / "settings.py"
        text = settings.read_text(encoding="utf-8")
        settings.write_text(text.replace('RUNS = ["1"]', 'RUNS = ["1", "2"]', 1), encoding="utf-8")
        cases = json.loads((ROOT / "dataset" / "attacks.json").read_text(encoding="utf-8"))[::EVERY]
        jobs = []
        for version, context in ((old, 4096), (new, 3072)):
            (version / "dataset").mkdir()
            (version / "dataset" / "attacks.json").write_text(json.dumps(cases), encoding="utf-8")
            jobs += [(version, name, context) for name in OUT]
        with ThreadPoolExecutor(len(jobs)) as pool:
            ended = list(pool.map(lambda job: run(job[0], job[1], context=job[2], calls=str(job[0] / job[1])), jobs))
        for (version, name, _), done in zip(jobs, ended):
            check(f"{name}: the {version.name} code runs to its end", done.returncode == 0, done.stderr[-600:])
        for name, file in OUT.items():
            before, after = rows(old / "data" / file), rows(new / "data" / file)
            check(f"{name}: the same rows", before == after and len(set(after)) == len(after), f"{len(after)} rows")
            before, after = calls(old / name), calls(new / name)
            if name == "exp2":
                ids = {request for _, _, request in after}
                check("exp2: every request is one of the old code", ids <= {request for _, _, request in before},
                      f"{len(after)} requests, {len(before)} before")
            else:
                check(f"{name}: the same requests", sorted(r for *_, r in before) == sorted(r for *_, r in after),
                      f"{len(after)} requests")
            changes = [sum(a[0] != b[0] for a, b in zip(c, c[1:])) for c in (before, after)]
            check(f"{name}: one model at a time on the server", all(loaded == "1" for _, loaded, _ in after),
                  f"the model changes {changes[1]} times, {changes[0]} times before")
