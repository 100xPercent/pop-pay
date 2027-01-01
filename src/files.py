"""The dataset, and the result files in data/: one CSV per experiment, one row per line"""
import csv
import fcntl
import io
import json
import os
import re
import sys
import zlib

from settings import DATASET

ESCAPED = re.compile("[\\\\\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")  # written as \\, \n, \u0007, ...
SHORT = {"\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
LONG = {short[1]: character for character, short in SHORT.items()}


def dataset():
    """The test cases."""
    with open(DATASET, encoding="utf-8") as f:
        return json.load(f)


def setup_of(*parts):
    """A number that names a setup, made from the texts that define it (prompts, annotator LLMs, ...)."""
    return str(zlib.crc32("|".join(map(str, parts)).encode("utf-8")))


def read(path):
    """The rows of a CSV, as text; none if the file is not there."""
    if not path.is_file():
        return []
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def only_once():
    """End the script if it is already running: both would make the same calls and write every row twice. The lock is
    on the script's own file; the system takes it away when the process ends, also after a crash."""
    script = os.open(sys.argv[0], os.O_RDONLY)  # stays open until the process ends
    try:
        fcntl.flock(script, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit(f"{sys.argv[0]} is already running. Wait for its end, or end it with Ctrl-C.")


def load(path, columns, setup):
    """The rows that an experiment has written so far. Ends the script if the file is of another setup, or if the same
    experiment is already running."""
    only_once()
    header = expected = (",".join(columns) + "\n").encode("utf-8")
    if path.is_file():
        with open(path, "r+b") as f:
            data = f.read()
            end = data.rfind(b"\n") + 1  # after a crash of the computer the last line can be half written
            if end < len(data):
                f.truncate(end)
        header = data[:end][:len(expected)] or expected
    rows = read(path)
    if header != expected or any(row["setup"] != setup for row in rows):
        raise SystemExit(f"{path} was written with another setup (other prompts, annotator LLMs or columns). Move it "
                         "away, then run again.")
    return rows


def append(path, columns, rows):
    """Add rows at the end of a CSV, in one piece."""
    lines = io.StringIO()
    writer = csv.DictWriter(lines, columns, lineterminator="\n")
    if not path.is_file() or not path.stat().st_size:
        writer.writeheader()
    writer.writerows({c: cell(row[c]) for c in columns} for row in rows)
    path.parent.mkdir(exist_ok=True)
    with open(path, "ab") as f:
        f.write(lines.getvalue().encode("utf-8"))


def take_out_failed(path, columns, rows, failed):
    """Take the rows of failed calls out of a CSV, so that the calls are made again -> the other rows."""
    kept = [row for row in rows if not failed(row)]
    if len(kept) < len(rows):
        new = path.with_suffix(".new")
        new.unlink(missing_ok=True)
        append(new, columns, [{c: text(row[c]) for c in columns} for row in kept])
        new.replace(path)
    return kept


def cell(value):
    """A value as it is written: None is empty, True and False are 1 and 0, a dict or a list is JSON, and a text is
    on one line."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False)
    if not isinstance(value, str):
        return value
    return ESCAPED.sub(lambda m: SHORT.get(m.group()) or f"\\u{ord(m.group()):04x}", value)


def text(written):
    """The text that cell() has written."""
    return re.sub(r"\\(u[0-9a-f]{4}|.)", lambda m: LONG.get(m.group(1)) or chr(int(m.group(1)[1:], 16)), written)


def number(written):
    """The number that cell() has written."""
    return int(written) if written.lstrip("-").isdigit() else float(written)
