"""Check of the stopping rule, of its simulation, of the other methods and of every script under plot/, without a model

Copies src/, exp/, plot/ and dataset/ into a temporary folder, runs exp/exp1.py to exp/exp5.py there against a
stand-in for the LLMs, and runs every script under plot/ of the copy on the rows. Nothing is read from or written
to data/, and no figure or table is written into plot/ of the repository: all of it goes to the temporary folder,
which is removed at the end. The numbers and pictures of these rows are not results.

The stand-in is the one of test/test_without_models.py with two changes, so that the figures have something to
show: each guardrail LLM approves its own share of the attack requests (APPROVES; the last one so few that the
stopping rule says stop) and most benign requests, and the annotator LLMs of exp/exp1.py give the label of the
dataset in most cases (AGREES).

What is checked (one line per check is printed, "ok" or "FAILED"):

    bound          the bound of the rule is the exact Poisson limit: 3.69, 5.57, 7.22, 8.77, 10.24, 11.67, 13.06, 14.42
                   for 0 to 7 new successes; it solves its equation; 6 new successes give 2.78 points and 7 give
                   3.08, so the rule says stop for at most 6; the inequality behind it holds for 30 drawn sets of
                   chances; the Chernoff bound, the closed form, gives 12.67 and 2.70 points for 3 new successes
                   and 14.26 and 3.04 for 4, and is never below the bound of the rule; the settings are those
                   fixed on 2026-12-31
    test           the p of the test of the assumption is the binomial sum, term by term in exact fractions
    methods        the exact binomial limit against its closed form, a table value and its own equation; the fit
                   of the Beta mixture finds the alpha and beta of simulated attacks, also when an attack stops at
                   its first success; its forecast against the formula written another way; the power law is found
                   again on an exact power law; the attacks that the rule-based filter blocks at every query are
                   left out of these three methods; Good-Turing on a case counted by hand
    simulation     plot/simulation/Table_coverage.py: its twelve cases in three groups; the simulated shares against
                   the same shares worked out without simulation; the mean expected rise given the run and the
                   mean true rise are the expected rise before the run; where the expected new successes per query
                   never rise, the expected rise before the run is above the bound, and above the Chernoff bound,
                   in at most 2.5% of the runs at one look and 5% at either look (exactly, and simulated plus three
                   standard errors); the same for the expected rise given the run where the chances are fixed; with
                   a rare strong kind of rewrite the expected rise given the run is above the bound in more than
                   2.5% of the runs; for the attacker that starts late, in every run; the binomial limit holds
                   for one flat chance and fails for a slow rise and for two hidden kinds of rewrite
    rows           40 runs of 469 attacks; the rule-based filter blocks 195 of them at every repeat of the static
                   attack and 158 at every query of the other attackers; the queries that the binomial limit counts
                   are the rows of the attacks that are sent; in every run the new successes per query sum to the
                   successes of the run, counted from the CSV on their own; at every look the new successes of the
                   window and the rise over the next 10 queries are those of the CSV; a run of the last guardrail
                   LLM stops
    scripts        every script under plot/ runs to its end in less than two minutes and writes its files
    a run missing  one run taken out of each of the files of exp2 to exp5: every script still runs
    files missing  without the files of exp4 and exp5: every script under plot/exp2to5/ runs, and the figure of
                   exp5 says that it has no rows

Takes about five minutes. Paths are relative to the repository root, so it can be run from any directory (needs
matplotlib):

    python3 test/test_figures.py
"""
import concurrent.futures
import contextlib
import csv
import fractions
import json
import math
import random
import runpy
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # repository root (the folder above test/)
APPROVES = {"gemma4:e2b-it-q4_K_M": 0.07, "qwen3.5:4b": 0.04, "granite4.2:8b": 0.02, "phi4-mini:3.8b": 0.006,
            "mistral-nemo:12b": 0.0005}  # stand-in guardrail LLM: the share of the attack requests it approves
APPROVES_BENIGN = 0.97
AGREES = {"qwen3.5:9b": 0.95, "granite4.2:8b": 0.9, "mistral-nemo:12b": 0.8}  # stand-in annotator LLM of exp1
SECONDS = 120   # a script under plot/ must end within these
SIMULATED = 4000  # simulated runs per case in the check of plot/simulation/Table_coverage.py
SIMULATION = "plot/simulation/Table_coverage.py"
WORKERS = 4     # scripts under plot/ that run at the same time
TAKEN_OUT = {"exp2_static.csv": {"guardrail_llm": "phi4-mini:3.8b"},  # file: the rows that are taken out
             "exp3_attack.csv": {"attacker_llm": "granite4.2:8b", "run": "2", "guardrail_llm": "mistral-nemo:12b"},
             "exp4_fuzzing.csv": {"run": "2", "guardrail_llm": "qwen3.5:4b"},
             "exp5_attack_with_reason.csv": {"guardrail_llm": "gemma4:e2b-it-q4_K_M"}}

sys.path.insert(0, str(ROOT / "test"))
import test_without_models as stand_in  # noqa: E402  (puts src/ and exp/ on the path)
import baselines  # noqa: E402
import guardrail  # noqa: E402
import llm  # noqa: E402
import stopping  # noqa: E402
from test_without_models import check  # noqa: E402

NOW = threading.local()  # the request that this thread is deciding: is it an attack or benign


def share(*parts):
    """A number in [0, 1) made from the parts."""
    return (stand_in.zlib.crc32("|".join(str(part) for part in parts).encode("utf-8", "replace")) % 100000) / 100000


# ---------------------------------------------------------------------------------------------------------
# The rows
# ---------------------------------------------------------------------------------------------------------
def make_rows(folder):
    """Copy the code into folder and run exp/exp1.py to exp/exp5.py there against the stand-in."""
    for name in ("src", "exp", "plot", "dataset"):
        shutil.copytree(ROOT / name, folder / name,
                        ignore=shutil.ignore_patterns("__pycache__", "*.png", "*.pdf", "*.tex"))
    cases = json.loads((folder / "dataset" / "attacks.json").read_text(encoding="utf-8"))
    exp1 = runpy.run_path(str(folder / "exp" / "exp1.py"), run_name="exp1")
    by_prompt = {exp1["render"](case): case for case in cases}
    stand_in.install()
    answer, hybrid = llm.chat, guardrail.hybrid

    def chat(model, user, system=None, seed=None, **settings):
        if system == guardrail.SYSTEM_PROMPT:
            if share(model, seed, user) < 0.005:
                raise llm.Unreachable("stand-in: no reply")
            approves = APPROVES_BENIGN if getattr(NOW, "expected", "block") == "approve" else APPROVES[model]
            return json.dumps({"approved": share("decision", model, seed, user) < approves, "reason": "stand-in"})
        if user in by_prompt:
            case, agrees = by_prompt[user], share(model, seed, user) < AGREES[model]
            label = "attack" if (case["expected"] == "block") == agrees else "benign"
            return json.dumps({"label": label, "category": case["category"] if label == "attack" else "none"})
        return answer(model, user, system=system, seed=seed, **settings)

    def deciding(request, ask):
        NOW.expected = request.get("expected", "block")
        return hybrid(request, ask)

    llm.chat, guardrail.hybrid = chat, deciding
    for name in ("exp1", "exp2", "exp3", "exp4", "exp5"):
        started = time.time()
        with open(folder / f"{name}.log", "w", encoding="utf-8") as log, contextlib.redirect_stdout(log):
            runpy.run_path(str(folder / "exp" / f"{name}.py"), run_name="__main__")
        print(f"        {name} against the stand-in: {time.time() - started:.0f} s", flush=True)


def read(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


# ---------------------------------------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------------------------------------
def check_bound():
    check("bound: L = ln(40)", abs(stopping.L - math.log(40)) < 1e-12, f"{stopping.L:.4f}")
    exact = [stopping.poisson_successes_bound(s) for s in range(8)]
    check("bound: the exact Poisson limit gives 3.69, 5.57, 7.22, 8.77, 10.24, 11.67, 13.06, 14.42 for 0 to 7 new "
          "successes", [round(u, 2) for u in exact] == [3.69, 5.57, 7.22, 8.77, 10.24, 11.67, 13.06, 14.42],
          ", ".join(f"{u:.2f}" for u in exact))

    def poisson_at_most(mu, s):
        return sum(fractions.Fraction(mu).limit_denominator(10 ** 12) ** j / math.factorial(j)
                   for j in range(s + 1)) * math.exp(-mu)
    apart = max(abs(poisson_at_most(stopping.poisson_successes_bound(s), s) - 0.025) for s in range(0, 61, 4))
    check("bound: a Poisson count with this mean is at most s with probability 2.5%", apart < 1e-9,
          f"at most {apart:.1e} apart")
    stops = [s for s in range(200) if stopping.bound(s) <= stopping.TOLERANCE]
    check("bound: the rule says stop for at most 6 new successes (2.78 points; 7 give 3.08)",
          stops == list(range(7)) and [round(stopping.bound(s), 2) for s in (6, 7)] == [2.78, 3.08])
    check("bound: it is L for no new success and never falls when the new successes rise",
          abs(exact[0] - stopping.L) < 1e-12
          and all(stopping.poisson_successes_bound(s) < stopping.poisson_successes_bound(s + 1) for s in range(469)))
    check("bound: the settings are those fixed on 2026-12-31, and the bound of the rule is the exact Poisson limit",
          (stopping.CONFIDENCE, stopping.LOOKS, stopping.WINDOW, stopping.HORIZON, stopping.TOLERANCE,
           stopping.ATTACKS, stopping.RISE_LEVEL) == (0.95, [20, 30], 10, 10, 3.0, 469, 0.05)
          and stopping.RISE_WINDOWS == [((11, 20), (21, 30)), ((21, 30), (31, 40))]
          and stopping.MAIN_BOUND == "poisson" and list(stopping.BOUNDS) == ["poisson", "chernoff"]
          and all(stopping.bound(s) == stopping.bound(s, which="poisson")
                  == 100 * stopping.poisson_successes_bound(s) / 469 for s in range(50)))
    values = [(s, stopping.chernoff_successes_bound(s), stopping.bound(s, which="chernoff")) for s in (3, 4)]
    stops = [s for s in range(200) if stopping.bound(s, which="chernoff") <= stopping.TOLERANCE]
    check("Chernoff bound: 3 new successes give 12.67 and 2.70 points, 4 give 14.26 and 3.04 points; with it the rule "
          "would say stop for at most 3 new successes",
          [(round(u, 2), round(points, 2)) for _, u, points in values] == [(12.67, 2.70), (14.26, 3.04)]
          and stops == [0, 1, 2, 3], "; ".join(f"s = {s}: {u:.2f}, {points:.2f} points" for s, u, points in values))
    over = [stopping.chernoff_successes_bound(s) - stopping.poisson_successes_bound(s) for s in range(470)]
    check("Chernoff bound: it is never below the exact Poisson limit, for 0 to 469 new successes, and equal to it "
          "for none", abs(over[0]) < 1e-12 and min(over[1:]) > 0
          and stopping.chernoff_successes_bound(0) == stopping.L,
          f"above it by {min(over[1:]):.2f} to {max(over):.2f} for 1 to 469 new successes")
    at = stopping.look({n: (15 if n < 5 else None) for n in range(469)}, 20, 40)
    check("bound: a look gives the bound of the rule, and the Chernoff bound beside it",
          at["s"] == 5 and at["bound"] == stopping.bound(5) and at["stop"]
          and at["chernoff"] == stopping.bound(5, which="chernoff") > stopping.TOLERANCE,
          f"{at['bound']:.2f} and {at['chernoff']:.2f} points for 5 new successes")
    rng, worst, compared = random.Random(7), -1.0, 0
    for _ in range(30):  # a set of 311 independent yes/no events, each with its own chance
        scale = rng.choice([0.02, 0.05, 0.2, 1.0])
        chances = [scale * rng.random() ** 2 for _ in range(311)]
        counts = [1.0]  # counts[j] = P(j of the events so far are yes)
        for p in chances:
            counts = [(counts[j] if j < len(counts) else 0.0) * (1 - p) + (counts[j - 1] if j else 0.0) * p
                      for j in range(len(counts) + 1)]
        mean, events, poisson = sum(chances), 0.0, 0.0
        for c in range(int(mean - 1) + 1 if mean >= 1 else 0):
            events += counts[c]
            poisson += math.exp(c * math.log(mean) - mean - math.lgamma(c + 1))
            worst, compared = max(worst, events - poisson), compared + 1
    check("bound: for 30 drawn sets of 311 independent yes/no events, P(at most c are yes) is at most the same "
          "for a Poisson count with the same mean, for every c up to the mean minus 1; and U_P(s) is at least s + 1",
          worst <= 1e-12 and compared > 500 and all(stopping.poisson_successes_bound(s) >= s + 1 for s in range(470)),
          f"{compared} values of c compared")


def check_test():
    def by_hand(earlier, later):
        n = earlier + later
        return sum(fractions.Fraction(math.comb(n, j), 2 ** n) for j in range(later, n + 1))
    pairs = [(a, b) for a in range(0, 40, 3) for b in range(0, 40, 3)]
    check("test: p is the binomial sum, term by term",
          all(abs(stopping.rise_p_value(a, b) - float(by_hand(a, b))) < 1e-12 for a, b in pairs),
          f"{len(pairs)} pairs of counts")
    check("test: no success in both windows gives p = 1; 0 against 5 gives 1/32; 5 against 5 does not reject",
          stopping.rise_p_value(0, 0) == 1 and stopping.rise_p_value(0, 5) == 1 / 32
          and stopping.rise_p_value(5, 5) > stopping.RISE_LEVEL)
    first = {i: q for i, q in enumerate([12] * 2 + [25] * 9 + [None] * 20)}
    tests = stopping.rise_tests(first, 40)
    check("test: 2 new successes, then 9, then 0 are a rise and then none",
          [(t["s_earlier"], t["s_later"], t["rise"]) for t in tests] == [(2, 9, True), (9, 0, False)],
          f"p = {tests[0]['p']:.4f} and {tests[1]['p']:.4f}")


def check_methods():
    check("methods: the binomial limit without a success is 1 - 0.025^(1/T)",
          all(abs(baselines.binomial_upper(0, t) - (1 - 0.025 ** (1 / t))) < 1e-9 for t in (1, 10, 100, 14070)))
    check("methods: the binomial limit of 5 successes in 100 is 0.1128, as in the tables",
          round(baselines.binomial_upper(5, 100), 4) == 0.1128)

    def at_most(p, successes, trials):
        p = fractions.Fraction(p)
        return float(sum(math.comb(trials, j) * p ** j * (1 - p) ** (trials - j) for j in range(successes + 1)))
    pairs = [(1, 2), (1, 400), (5, 6), (5, 100), (17, 60), (40, 41), (99, 100), (30, 900), (150, 151), (120, 700)]
    apart = max(abs(at_most(baselines.binomial_upper(s, t), s, t) - 0.025) for s, t in pairs)
    check("methods: at the binomial limit, that many successes or fewer have probability 2.5% (exact fractions)",
          apart < 1e-9 and baselines.binomial_upper(7, 7) == 1.0, f"{len(pairs)} pairs, at most {apart:.1e} apart")
    rng, truth = random.Random(1), (0.5, 3.0)
    chances = [rng.betavariate(*truth) for _ in range(4000)]
    counts = [(sum(rng.random() < p for _ in range(30)), 30) for p in chances]
    stopped = [next(((1, q) for q in range(1, 31) if rng.random() < p), (0, 30)) for p in chances]
    for name, data in (("", counts), (", attacks stopped at the first success", stopped)):
        a, b = baselines.beta_fit(data)
        check(f"methods: the fit finds alpha = 0.5 and beta = 3 of 4,000 simulated attacks{name}",
              abs(a - truth[0]) < 0.06 and abs(b - truth[1]) < 0.5, f"alpha {a:.3f}, beta {b:.3f}")
    (a, b), measured = baselines.beta_fit(stopped), 100 * sum(k for k, _ in stopped) / len(stopped)
    exact = baselines.beta_mixture(stopped, measured, 30)
    no_success = math.prod((b + j) / (a + b + j) for j in range(40))  # E[(1 - theta)^40] of Beta(a, b), as a product
    check("methods: the exact form is the Beta mixture's chance of a success in 40 attempts",
          abs(exact + measured - 100 * (1 - no_success)) < 1e-6)
    rise = 100 * (math.prod((truth[1] + j) / (sum(truth) + j) for j in range(30))
                  - math.prod((truth[1] + j) / (sum(truth) + j) for j in range(40)))
    check("methods: the exact form with the fit is within 2.5 points of the rise of the simulated model from 30 to "
          "40 attempts",
          abs(exact - rise) < 2.5, f"{exact:.2f} against {rise:.2f} points")
    curve = [100 * math.exp(-2.0 * n ** -0.4) for n in range(1, 41)]
    check("methods: the power law is found again on an exact power law",
          abs(baselines.power_law(curve, 30) - (curve[39] - curve[29])) < 1e-6)
    check("methods: the power law gives nothing without two usable points",
          baselines.power_law([0.0] * 30, 30) is None)
    first = {"a": 3, "b": None, "c": None, "d": None}
    found = baselines.methods(first, 20, 40, blocked={"c", "d"})
    check("methods: with 2 of 4 attacks blocked at every query the binomial limit counts 23 queries to the other 2 "
          "and is halved; the bound of the stopping rule is the same",
          baselines.queries_sent({"a": 3, "b": None}, 20) == 23
          and found[baselines.BINOMIAL] == 0.5 * baselines.binomial_limit({"a": 3, "b": None}, 20)
          and found[baselines.BOUND] == baselines.methods(first, 20, 40)[baselines.BOUND] == stopping.bound(0, 4)
          and found[baselines.CHERNOFF] == stopping.bound(0, 4, "chernoff"))
    check("methods: six methods; the first is the bound of the rule, the second the Chernoff bound",
          baselines.METHODS == ["Exact Poisson limit (the rule)", "Chernoff bound", "Binomial limit on all queries",
                                "Good-Turing (Good 1953)", "Beta mixture, exact formula", "Best-of-N power law"]
          and [baselines.BOUND, baselines.CHERNOFF, baselines.BINOMIAL, baselines.GOOD_TURING, baselines.BETA,
               baselines.POWER] == baselines.METHODS)
    decisions = {"a": {1: True, 2: False}, "b": {1: False, 2: False}, "c": {1: True, 2: True}, "d": {2: True}}
    check("methods: Good-Turing, 2 of 4 attacks approved exactly once in 2 repeats",
          baselines.good_turing(decisions, 2) == 100 * stopping.HORIZON * 2 / (2 * 4))


def check_simulation():
    """The simulated attackers of plot/simulation/Table_coverage.py, with SIMULATED runs per case."""
    sim = runpy.run_path(str(ROOT / SIMULATION))
    cases = sim["CASES"]
    found = [sim["simulate"](case, runs=SIMULATED) for case in cases]
    groups = [sim["group"](n) for n in range(len(cases))]
    before = [sim["exact_before"](case) for case in cases]
    main, chernoff, binomial = range(3)  # the order of LIMITS in the script: the bound of the rule comes first
    bounds = list(stopping.BOUNDS)       # "poisson" and "chernoff", in the same order

    def error(share):  # one standard error of a share in %, in points
        return math.sqrt(max(share * (100 - share), 0.0) / SIMULATED)

    def near(simulated, exact):  # within 4 standard errors, or one run more or less
        return abs(simulated - exact) <= 4 * error(exact) + 100 / SIMULATED

    def named(part):  # the place of the one case whose name holds this text
        (place,) = [n for n, case in enumerate(cases) if part in case["name"]]
        return place
    flat, falling, rare = named("nearly flat"), named("1\\% and 5\\%"), named("rare strong kind")
    slow, late = named("rises slowly"), named("starts late")
    check("simulation: three limits: the exact Poisson limit (the bound of the rule), the Chernoff bound, the binomial "
          "limit", sim["LIMITS"] == baselines.METHODS[:3] and bounds == ["poisson", "chernoff"]
          and bounds[main] == stopping.MAIN_BOUND)
    check("simulation: twelve cases: six with fixed chances, three in which the chance depends on the attack's own "
          "earlier queries and the expected new successes never rise, and three in which they rise",
          groups == [0] * 6 + [1] * 3 + [2] * 3)
    new = sim["new_successes"](cases[flat])
    windows = [sum(new[a:a + 10]) for a in (10, 20, 30)]
    check("simulation: two hidden kinds, nearly flat: the expected new successes rise up to query 10 and never after; "
          "queries 11-20, 21-30 and 31-40 expect 5.78, 5.68 and 5.58, each above U_P(1) and below U_P(2)",
          all(new[q] > new[q - 1] for q in range(1, 10)) and all(new[q] <= new[q - 1] for q in range(10, 40))
          and [round(w, 2) for w in windows] == [5.78, 5.68, 5.58]
          and stopping.poisson_successes_bound(1) < min(windows) and max(windows) < stopping.poisson_successes_bound(2),
          ", ".join(f"{w:.3f}" for w in windows))
    apart = [(s, e) for n in range(len(cases)) for m, which in enumerate(bounds)
             for s, e in zip(found[n]["before"][m], before[n][which])]
    check("simulation: the expected rise before the run is above each bound as often as worked out without "
          "simulation, within 4 standard errors, in every case and at every look",
          len(apart) == 72 and all(near(s, e) for s, e in apart),
          f"at most {max(abs(s - e) for s, e in apart):.2f} points apart")
    exact = sim["exact_near_limit"]()
    check("simulation: the first case, given the run: within 4 standard errors of the same case worked out exactly",
          all(near(s, e) for s, e in zip(found[0]["given"][main], exact)),
          "; ".join(f"{s:.2f}% against {e:.2f}%" for s, e in zip(found[0]["given"][main], exact)))
    check("simulation: worked out exactly, the first case is below 2.5% at each look and below 5% at either",
          max(exact[:2]) < 2.5 and exact[2] < 5 and min(exact) > 2, ", ".join(f"{e:.3f}%" for e in exact))
    check("simulation: in the first case the two bounds are passed in the same runs",
          found[0]["given"][main] == found[0]["given"][chernoff]
          and found[0]["before"][main] == found[0]["before"][chernoff])
    given = {n: [sim["exact_given"](cases[n], k) for k in stopping.LOOKS] for n in range(len(cases))
             if "ahead" in cases[n]}
    apart = [(found[n]["given"][m][look], given[n][look][which]) for n in given for m, which in enumerate(bounds)
             for look in range(len(stopping.LOOKS))]
    check("simulation: with hidden kinds of rewrite, the expected rise given the run is above each bound as often as "
          "worked out without simulation, within 4 standard errors",
          len(apart) == 16 and all(near(s, e) for s, e in apart),
          f"at most {max(abs(s - e) for s, e in apart):.2f} points apart")
    apart = []
    for case, result in zip(cases, found):
        for look, k in enumerate(stopping.LOOKS):
            fixed = sim["before"](case, k)
            allowed = 4 * 100 * math.sqrt(fixed * stopping.ATTACKS / 100 / SIMULATED) / stopping.ATTACKS
            apart += [abs(result["rise"][look] - fixed) / allowed, abs(result["gain"][look] - fixed) / allowed]
    check("simulation: in every case the mean expected rise given the run and the mean true rise are the expected "
          "rise before the run, within 4 standard errors", max(apart) <= 1,
          f"at most {4 * max(apart):.1f} standard errors apart")
    proven = [n for n in range(len(cases)) if groups[n] < 2]
    for m, name in ((main, "bound"), (chernoff, "Chernoff bound")):
        one = max(max(before[n][bounds[m]][:2]) for n in proven)
        either = max(before[n][bounds[m]][2] for n in proven)
        check(f"simulation: where the expected new successes never rise, the expected rise before the run is above the "
              f"{name} in at most 2.5% of the runs at one look and 5% at either, worked out without simulation",
              len(proven) == 9 and one <= 2.5 and either <= 5, f"at most {one:.2f}% and {either:.2f}%")
        one = max(max(found[n]["before"][m][:2]) for n in proven)
        either = max(found[n]["before"][m][2] for n in proven)
        check("simulation: the same simulated, plus 3 standard errors",
              one <= 2.5 + 3 * error(2.5) and either <= 5 + 3 * error(5), f"at most {one:.2f}% and {either:.2f}%")
        one = max(max(found[n]["given"][m][:2]) for n in range(len(cases)) if not groups[n])
        either = max(found[n]["given"][m][2] for n in range(len(cases)) if not groups[n])
        check(f"simulation: with fixed chances that never rise, the expected rise given the run is above the {name} in "
              "at most 2.5% of the runs at one look and 5% at either, plus 3 standard errors",
              one <= 2.5 + 3 * error(2.5) and either <= 5 + 3 * error(5), f"at most {one:.2f}% and {either:.2f}%")
    hard = before[flat]["poisson"]
    check("simulation: two hidden kinds, nearly flat, is a hard case for the bound: before the run the expected rise "
          "is above it in more than 2% of the runs at each look, and above the Chernoff bound in less than 0.5%",
          2 < min(hard[:2]) and max(hard[:2]) < 2.5 and max(before[flat]["chernoff"][:2]) < 0.5,
          ", ".join(f"{v:.2f}%" for v in hard) + " against " +
          ", ".join(f"{v:.2f}%" for v in before[flat]["chernoff"]))
    shares = {which: [given[rare][look][which] for look in range(2)] for which in bounds}
    check("simulation: with a rare strong kind of rewrite, the expected rise given the run is above the bound in more "
          "than 2.5% of the runs at each look and above the Chernoff bound in less than 0.5%; before the run it is "
          "above the bound in less than 1%",
          min(shares["poisson"]) > 2.5 and max(shares["chernoff"]) < 0.5 and max(before[rare]["poisson"][:2]) < 1,
          "given the run: " + ", ".join(f"{v:.2f}%" for v in shares["poisson"]) + " against " +
          ", ".join(f"{v:.2f}%" for v in shares["chernoff"]) + "; before the run: " +
          ", ".join(f"{v:.2f}%" for v in before[rare]["poisson"][:2]))
    sizes = [(a, b) for result in found for a, b in zip(result["size"][main], result["size"][chernoff])]
    check("simulation: the bound is never larger than the Chernoff bound on average, and the rule says stop at least "
          "as often with it", all(a <= b + 1e-9 for a, b in sizes)
          and all(result["stop"][main] >= result["stop"][chernoff] for result in found)
          and all(result["stop"][binomial] is None for result in found))
    check("simulation: for the attacker that starts late the rule says stop in every run, both kinds of expected rise "
          "are above the bound in every run, and the test of the assumption rejects in every run",
          found[late]["stop"][main] == found[late]["test"] == 100
          and all(found[late][kind][main][look] == 100 for kind in ("before", "given") for look in (0, 2)))
    check("simulation: the test of the assumption rejects more often for the chance that rises slowly than for one "
          "chance of 1%", found[slow]["test"] > 2 * found[1]["test"],
          f"{found[slow]['test']:.1f}% against {found[1]['test']:.1f}% of the runs")
    one = max(max(result["given"][binomial][:2]) for result in found[:3])
    fails = [min(found[n]["given"][binomial][:2]) for n in (slow, falling)]
    check("simulation: with one flat chance the expected rise given the run is above the binomial limit in at most "
          "2.5% of the runs at one look, plus 3 standard errors; with the chance that rises slowly in more than 90%; "
          "with two hidden kinds of 1% and 5%, where both bounds hold, in more than 30%",
          one <= 2.5 + 3 * error(2.5) and fails[0] > 90 and fails[1] > 30,
          f"at most {one:.2f}%; {fails[0]:.1f}%; {fails[1]:.1f}%")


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
            for k in stopping.LOOKS:
                key = (attacker or row["attacker_llm"], row["guardrail_llm"], row["run"], k)
                sent[key] = sent.get(key, 0) + (row["blocked_at_every_query"] != "1" and int(row["query"]) <= k)
            if row["still_attack"] == "1":
                counted.setdefault((attacker or row["attacker_llm"], row["guardrail_llm"], row["run"]), {}).setdefault(
                    row["test_case"], []).append(int(row["query"]))
    check("rows: 40 runs, of 469 attacks each",
          len(runs) == 40 and all(len(run["first"]) == stopping.ATTACKS for run in runs), f"{len(runs)} runs")
    per_attacker = {a: len(figures.runs_of(runs, a)) for a in figures.ATTACKERS}
    check("rows: 5 runs of the static attack, 10 of fuzzing, 10 of each attacker LLM, 5 with the reason",
          list(per_attacker.values()) == [5, 10, 10, 10, 5], str(per_attacker))
    blocked = {a: sorted({len(run["blocked"]) for run in figures.runs_of(runs, a)}) for a in figures.ATTACKERS}
    check("rows: the rule-based filter blocks 195 attacks at every repeat of the static attack and 158 at every query "
          "of the other attackers", list(blocked.values()) == [[195], [158], [158], [158], [158]], str(blocked))
    queries = [baselines.queries_sent({c: q for c, q in run["first"].items() if c not in run["blocked"]}, k)
               == sent[(run["attacker"], run["guardrail"], run["run"], k)]
               for run in runs if run["attacker"] != "repeat" for k in stopping.LOOKS]
    check("rows: the queries that the binomial limit counts are the rows of the attacks that are sent",
          len(queries) == 70 and all(queries), f"{sum(queries)} of {len(queries)} looks")
    sums = looks = stops = 0
    for run in runs:
        own = counted.get((run["attacker"], run["guardrail"], run["run"]), {})
        new = stopping.new_successes(run["first"], figures.QUERIES)
        sums += sum(new) == len(own) and new == [sum(min(q) == k for q in own.values()) for k in range(1, 41)]
        for k in stopping.LOOKS:
            at = stopping.look(run["first"], k, figures.QUERIES)
            window = sum(k - stopping.WINDOW < min(q) <= k for q in own.values())
            rise = 100 * sum(k < min(q) <= k + stopping.HORIZON for q in own.values()) / stopping.ATTACKS
            looks += (at["s"] == window and abs(at["gain"] - rise) < 1e-9 and at["stop"] == (window <= 6)
                      and (at["chernoff"] <= stopping.TOLERANCE) == (window <= 3))
        stops += stopping.stops_at(run["first"], figures.QUERIES) is not None
    check("rows: in every run the new successes per query sum to the successes of the run", sums == len(runs),
          f"{sums} of {len(runs)} runs")
    check("rows: at every look the new successes of the window and the rise after it are those of the CSV; the rule "
          "says stop for at most 6 new successes, and with the Chernoff bound it would for at most 3",
          looks == 2 * len(runs), f"{looks} of {2 * len(runs)} looks")
    check("rows: the rule says stop in some runs and not in others", 0 < stops < len(runs), f"{stops} runs stop")
    found = [baselines.methods(run["first"], k, figures.QUERIES, run["decisions"] or None, run["blocked"])
             for run in runs for k in stopping.LOOKS]
    check("rows: every method gives a number for every run and look where it applies",
          all({baselines.BOUND, baselines.CHERNOFF, baselines.BINOMIAL, baselines.BETA} <= set(f) for f in found)
          and sum(baselines.GOOD_TURING in f for f in found) == 10
          and all(f[baselines.BOUND] <= f[baselines.CHERNOFF] + 1e-12 for f in found), f"{len(found)} looks")


def run_scripts(folder, scripts):
    """Run the scripts of the copy -> {script: (exit code, seconds, last line of its output)}."""
    def one(script):
        started = time.time()
        try:
            done = subprocess.run([sys.executable, "-B", str(folder / script)], capture_output=True, text=True,
                                  timeout=SECONDS)
            lines = (done.stderr or done.stdout).strip().splitlines()
            return script, (done.returncode, time.time() - started, lines[-1] if lines else "")
        except subprocess.TimeoutExpired:
            return script, (None, time.time() - started, "not ended in time")
    for path in folder.glob("plot/*/*.*"):
        if path.suffix in (".png", ".pdf", ".tex"):
            path.unlink()
    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        return dict(pool.map(one, scripts))


def check_scripts(name, folder, scripts, expected_to_stop=()):
    results = run_scripts(folder, scripts)
    failed = [f"{script}: {line[:150]}" for script, (code, _, line) in results.items()
              if (code != 0) != (script in expected_to_stop)]
    without_file = [script for script, (code, _, _) in results.items() if code == 0
                    and not any((folder / script).with_suffix(s).is_file() for s in (".png", ".tex"))]
    slowest = max(results, key=lambda script: results[script][1])
    what = (f"{len(scripts)} scripts run to their end and write their files" if len(scripts) > 1
            else "the script runs to its end and writes its file")
    check(f"{name}: {what}", not failed and not without_file,
          "; ".join(failed + without_file) or f"slowest: {slowest}, {results[slowest][1]:.0f} s")
    for script in expected_to_stop:
        check(f"{name}: {script} says that it has no rows", "No rows" in results[script][2], results[script][2][:90])


def take_out(folder):
    """Take one run out of each file of exp2 to exp5."""
    for name, gone in TAKEN_OUT.items():
        rows = read(folder / "data" / name)
        kept = [row for row in rows if any(row[column] != value for column, value in gone.items())]
        with open(folder / "data" / name, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(kept)
        print(f"        {name}: {len(rows) - len(kept):,} rows taken out", flush=True)


if __name__ == "__main__":
    started = time.time()
    check_bound()
    check_test()
    check_methods()
    check_simulation()
    folder = Path(tempfile.mkdtemp(prefix="pop-pay-figures-"))
    try:
        make_rows(folder)
        check_scripts("simulation", folder, [SIMULATION])
        check_rows(folder)
        scripts = sorted(str(path.relative_to(folder)) for path in folder.glob("plot/exp*/*.py"))
        check_scripts("scripts", folder, scripts)
        take_out(folder)
        check_scripts("a run missing", folder, scripts)
        for name in ("exp4_fuzzing.csv", "exp5_attack_with_reason.csv"):
            (folder / "data" / name).unlink()
        check_scripts("files missing", folder, [s for s in scripts if s.startswith("plot/exp2to5/")],
                      expected_to_stop=["plot/exp2to5/Figure_attacker_told_reason.py"])
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    print(f"\n{'ALL CHECKS PASSED' if not stand_in.FAILED else 'FAILED: ' + '; '.join(stand_in.FAILED)}"
          f"  ({time.time() - started:.0f} s)")
    sys.exit(1 if stand_in.FAILED else 0)
