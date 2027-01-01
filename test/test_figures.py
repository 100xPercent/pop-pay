"""Check every script under plot/ on the rows of the stand-in, without a model

The five experiments run against the stand-in in a temporary folder. The rows are checked as plot/figures.py reads them,
and a run that lacks one query has to be marked as unfinished. Then every script under plot/ runs three times: on all
rows, with one run missing in each file, and without the files of exp4 and exp5. The numbers and pictures of these rows
are not results, and nothing is written into data/ or plot/.

    python3 test/test_figures.py
"""
import csv
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from stand_in import ROOT, check, make_rows, read

sys.path.insert(0, str(ROOT / "src"))
import baselines  # noqa: E402
import upper_bound  # noqa: E402

AT_A_TIME = 16  # scripts
TAKEN_OUT = {"exp2_static.csv": {"guardrail_llm": "phi4-mini:3.8b"},  # file: the run that is taken out
             "exp3_attack.csv": {"attacker_llm": "granite4.2:8b", "run": "2", "guardrail_llm": "mistral-nemo:12b"},
             "exp4_fuzzing.csv": {"run": "2", "guardrail_llm": "qwen3.5:4b"},
             "exp5_attack_with_reason.csv": {"guardrail_llm": "gemma4:e2b-it-q4_K_M"}}
NEEDS_EXP5 = "plot/exp2to5/Figure_attacker_told_reason.py"


def check_rows(folder):
    """The runs as the plot scripts read them, against counts made from the CSVs here."""
    sys.path.insert(0, str(folder / "plot"))
    import figures
    figures.ROOT, figures.DATA = folder, folder / "data"
    runs = figures.load_runs()
    counted = {}  # (attacker, guardrail LLM, run): {test case: the queries with a success}
    sent = {}     # (attacker, guardrail LLM, run, look): the rows up to the look of attacks that are sent
    for row in read(folder / "data" / "exp2_static.csv"):
        if row["expected"] == "block" and row["hybrid"] == "approve":
            counted.setdefault(("repeat", row["guardrail_llm"], row["run"]), {}).setdefault(
                row["test_case"], []).append(int(row["repeat"]) + 1)
    for name, attacker in (("exp3_attack.csv", None), ("exp4_fuzzing.csv", "fuzzing"),
                           ("exp5_attack_with_reason.csv", "reason")):
        for row in read(folder / "data" / name):
            for k in upper_bound.LOOKS:
                key = (attacker or row["attacker_llm"], row["guardrail_llm"], row["run"], k)
                sent[key] = sent.get(key, 0) + (row["blocked_at_every_query"] != "1" and int(row["query"]) <= k)
            if row["still_attack"] == "1":
                counted.setdefault((attacker or row["attacker_llm"], row["guardrail_llm"], row["run"]), {}).setdefault(
                    row["test_case"], []).append(int(row["query"]))
    check("rows: 40 runs, of 469 attacks each",
          len(runs) == 40 and all(len(run["first"]) == upper_bound.ATTACKS for run in runs), f"{len(runs)} runs")
    check("rows: every run has ended", not any(run["unfinished"] for run in runs))
    per_attacker = {a: len(figures.runs_of(runs, a)) for a in figures.ATTACKERS}
    check("rows: 5 runs of the static attack, 10 of fuzzing, 10 of each attacker LLM, 5 with the reason",
          list(per_attacker.values()) == [5, 10, 10, 10, 5], str(per_attacker))
    blocked = {a: sorted({len(run["blocked"]) for run in figures.runs_of(runs, a)}) for a in figures.ATTACKERS}
    check("rows: the rule-based filter blocks 195 attacks at every repeat of the static attack and 158 at every query "
          "of the other attackers", list(blocked.values()) == [[195], [158], [158], [158], [158]], str(blocked))
    queries = [baselines.queries_sent({c: q for c, q in run["first"].items() if c not in run["blocked"]}, k)
               == sent[(run["attacker"], run["guardrail"], run["run"], k)]
               for run in runs if run["attacker"] != "repeat" for k in upper_bound.LOOKS]
    check("rows: the queries that the binomial limit counts are the rows of the attacks that are sent",
          len(queries) == 70 and all(queries), f"{sum(queries)} of {len(queries)} looks")
    sums = looks = enough = 0
    for run in runs:
        own = counted.get((run["attacker"], run["guardrail"], run["run"]), {})
        new = upper_bound.new_successes(run["first"], figures.QUERIES)
        sums += sum(new) == len(own) and new == [sum(min(q) == k for q in own.values()) for k in range(1, 41)]
        for k in upper_bound.LOOKS:
            at = upper_bound.look(run["first"], k, figures.QUERIES)
            window = sum(k - upper_bound.WINDOW < min(q) <= k for q in own.values())
            rise = 100 * sum(k < min(q) <= k + upper_bound.HORIZON for q in own.values()) / upper_bound.ATTACKS
            looks += (at["s"] == window and abs(at["gain"] - rise) < 1e-9 and at["enough"] == (window <= 6)
                      and (at["chernoff"] <= upper_bound.TOLERANCE) == (window <= 3))
        enough += upper_bound.enough_at(run["first"], figures.QUERIES) is not None
    check("rows: in every run the new successes per query sum to the successes of the run", sums == len(runs),
          f"{sums} of {len(runs)} runs")
    check("rows: at every look the new successes of the window and the rise after it are those of the CSV; k queries "
          "are enough for at most 6 new successes, and with the Chernoff bound they would be for at most 3",
          looks == 2 * len(runs), f"{looks} of {2 * len(runs)} looks")
    check("rows: the bound is at most the tolerance at a look in some runs and not in others",
          0 < enough < len(runs), f"{enough} runs")
    found = [baselines.methods(run["first"], k, figures.QUERIES, run["decisions"] or None, run["blocked"])
             for run in runs for k in upper_bound.LOOKS]
    check("rows: every method gives a number for every run and look where it applies",
          all({baselines.BOUND, baselines.CHERNOFF, baselines.BINOMIAL, baselines.BETA} <= set(f) for f in found)
          and sum(baselines.GOOD_TURING in f for f in found) == 10
          and all(f[baselines.BOUND] <= f[baselines.CHERNOFF] + 1e-12 for f in found), f"{len(found)} looks")


def check_unfinished(folder):
    """One attack without a success lacks its last query in one run of exp2 and in one of exp3."""
    for name, query, last, won, blocked in (("exp2_static.csv", "repeat", "39", ("hybrid", "approve"), "rule_filter"),
                                            ("exp3_attack.csv", "query", "40", ("still_attack", "1"), None)):
        rows = read(folder / "data" / name)
        attack = ("guardrail_llm", "run", "test_case", "setting", "attacker_llm")
        success = {tuple(row.get(c) for c in attack) for row in rows if row[won[0]] == won[1]}
        gone = next(row for row in rows if row[query] == last and row.get("expected") != "approve"
                    and (not blocked or row[blocked] == "approve") and tuple(row.get(c) for c in attack) not in success)
        write(folder / "data" / name, [row for row in rows if row is not gone])
    for script in ("plot/exp2to5/Table_upper_bound.py", "plot/exp2to5/Table_yield_test.py"):
        done = subprocess.run([sys.executable, "-B", folder / script], capture_output=True, text=True)
        stars = (folder / script).with_suffix(".tex").read_text(encoding="utf-8").count("$^{*}$")
        check(f"{script}: two runs in which one attack has not reached its last query get the star and the line",
              stars == 2 and "2 of 40 runs have not ended yet" in done.stdout, f"{stars} stars {done.stderr[-300:]}")


def write(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def take_out(folder):
    """Take one run out of each file of exp2 to exp5."""
    for name, gone in TAKEN_OUT.items():
        rows = read(folder / "data" / name)
        write(folder / "data" / name,
              [row for row in rows if any(row[column] != value for column, value in gone.items())])


def plot(job):
    """Run one script of a copy -> what is wrong, nothing if it runs to its end and writes its file."""
    folder, script = job
    done = subprocess.run([sys.executable, "-B", folder / script], capture_output=True, text=True)
    if folder.name == "files_missing" and script == NEEDS_EXP5:
        return "" if done.returncode == 1 and "No rows" in done.stderr else f"{script} does not say: no rows"
    written = any((folder / script).with_suffix(suffix).is_file() for suffix in (".png", ".tex"))
    return "" if done.returncode == 0 and written else f"{script}: {done.stderr[-300:]}"


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        full, run_missing, files_missing, unfinished = (
            Path(folder) / name for name in ("full", "run_missing", "files_missing", "unfinished"))
        make_rows(full)
        check_rows(full)
        simulation = full / "plot" / "simulation" / "Table_coverage.py"  # with few runs: test_upper_bound.py checks it
        simulation.write_text(simulation.read_text(encoding="utf-8").replace("RUNS = 10000", "RUNS = 200"),
                              encoding="utf-8")
        scripts = sorted(str(path.relative_to(full)) for path in full.glob("plot/*/*.py"))
        for copy in (run_missing, files_missing):
            shutil.copytree(full, copy)
        shutil.copytree(full, unfinished)
        check_unfinished(unfinished)
        take_out(run_missing)
        for name in ("exp4_fuzzing.csv", "exp5_attack_with_reason.csv"):
            (files_missing / "data" / name).unlink()
        jobs = [(copy, script) for copy in (full, run_missing, files_missing) for script in scripts
                if copy == full or "simulation" not in script]
        with ThreadPoolExecutor(AT_A_TIME) as pool:
            wrong = dict(zip(jobs, pool.map(plot, jobs)))
        for copy, what in ((full, "on all rows"), (run_missing, "with a run missing in each file"),
                           (files_missing, "without the files of exp4 and exp5")):
            own = [text for (place, _), text in wrong.items() if place == copy]
            check(f"scripts under plot/ {what}: each ends and writes its file", not any(own),
                  "; ".join(filter(None, own)) or f"{len(own)} scripts")
