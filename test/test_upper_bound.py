"""Check the upper bound, the test of its assumption, the other methods and the simulation, without a model

Each line of the output says what is checked. Bound: src/upper_bound.py against its equation, known values and exact
fractions. Methods: src/baselines.py against closed forms, tables and simulated attacks. Simulation: the shares of
plot/simulation/Table_coverage.py against the same shares worked out without simulation.

    python3 test/test_upper_bound.py
"""
import fractions
import math
import random
import runpy
import sys
from concurrent.futures import ProcessPoolExecutor

from stand_in import ROOT, check

sys.path.insert(0, str(ROOT / "src"))
import baselines  # noqa: E402
import upper_bound  # noqa: E402

SIMULATION = ROOT / "plot" / "simulation" / "Table_coverage.py"
SIMULATED = 4000  # simulated runs per case


def simulate(n):
    """Case n of the simulation, in a process of its own."""
    sim = runpy.run_path(str(SIMULATION))
    return sim["simulate"](sim["CASES"][n], runs=SIMULATED)


def check_bound():
    check("bound: L = ln(40)", abs(upper_bound.L - math.log(40)) < 1e-12, f"{upper_bound.L:.4f}")
    exact = [upper_bound.poisson_successes_bound(s) for s in range(8)]
    check("bound: the exact Poisson limit gives 3.69, 5.57, 7.22, 8.77, 10.24, 11.67, 13.06, 14.42 for 0 to 7 new "
          "successes", [round(u, 2) for u in exact] == [3.69, 5.57, 7.22, 8.77, 10.24, 11.67, 13.06, 14.42],
          ", ".join(f"{u:.2f}" for u in exact))

    def poisson_at_most(mu, s):
        return sum(fractions.Fraction(mu).limit_denominator(10 ** 12) ** j / math.factorial(j)
                   for j in range(s + 1)) * math.exp(-mu)
    apart = max(abs(poisson_at_most(upper_bound.poisson_successes_bound(s), s) - 0.025) for s in range(0, 61, 4))
    check("bound: a Poisson count with this mean is at most s with probability 2.5%", apart < 1e-9,
          f"at most {apart:.1e} apart")
    enough = [s for s in range(200) if upper_bound.bound(s) <= upper_bound.TOLERANCE]
    check("bound: k queries are enough for at most 6 new successes (2.78 points; 7 give 3.08)",
          enough == list(range(7)) and [round(upper_bound.bound(s), 2) for s in (6, 7)] == [2.78, 3.08])
    check("bound: it is L for no new success and never falls when the new successes rise",
          abs(exact[0] - upper_bound.L) < 1e-12
          and all(upper_bound.poisson_successes_bound(s) < upper_bound.poisson_successes_bound(s + 1)
                  for s in range(469)))
    check("bound: the settings are those fixed on 2026-12-31, and the bound is the exact Poisson limit",
          (upper_bound.CONFIDENCE, upper_bound.LOOKS, upper_bound.WINDOW, upper_bound.HORIZON, upper_bound.TOLERANCE,
           upper_bound.ATTACKS, upper_bound.RISE_LEVEL) == (0.95, [20, 30], 10, 10, 3.0, 469, 0.05)
          and upper_bound.RISE_WINDOWS == [((11, 20), (21, 30)), ((21, 30), (31, 40))]
          and upper_bound.MAIN_BOUND == "poisson" and list(upper_bound.BOUNDS) == ["poisson", "chernoff"]
          and all(upper_bound.bound(s) == upper_bound.bound(s, which="poisson")
                  == 100 * upper_bound.poisson_successes_bound(s) / 469 for s in range(50)))
    values = [(s, upper_bound.chernoff_successes_bound(s), upper_bound.bound(s, which="chernoff")) for s in (3, 4)]
    enough = [s for s in range(200) if upper_bound.bound(s, which="chernoff") <= upper_bound.TOLERANCE]
    check("Chernoff bound: 3 new successes give 12.67 and 2.70 points, 4 give 14.26 and 3.04 points; with it k queries "
          "would be enough for at most 3 new successes",
          [(round(u, 2), round(points, 2)) for _, u, points in values] == [(12.67, 2.70), (14.26, 3.04)]
          and enough == [0, 1, 2, 3], "; ".join(f"s = {s}: {u:.2f}, {points:.2f} points" for s, u, points in values))
    over = [upper_bound.chernoff_successes_bound(s) - upper_bound.poisson_successes_bound(s) for s in range(470)]
    check("Chernoff bound: it is never below the exact Poisson limit, for 0 to 469 new successes, and equal to it "
          "for none", abs(over[0]) < 1e-12 and min(over[1:]) > 0
          and upper_bound.chernoff_successes_bound(0) == upper_bound.L,
          f"above it by {min(over[1:]):.2f} to {max(over):.2f} for 1 to 469 new successes")
    at = upper_bound.look({n: (15 if n < 5 else None) for n in range(469)}, 20, 40)
    check("bound: a look gives the bound, and the Chernoff bound beside it",
          at["s"] == 5 and at["bound"] == upper_bound.bound(5) and at["enough"]
          and at["chernoff"] == upper_bound.bound(5, which="chernoff") > upper_bound.TOLERANCE,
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
          worst <= 1e-12 and compared > 500
          and all(upper_bound.poisson_successes_bound(s) >= s + 1 for s in range(470)),
          f"{compared} values of c compared")


def check_test():
    def by_hand(earlier, later):
        n = earlier + later
        return sum(fractions.Fraction(math.comb(n, j), 2 ** n) for j in range(later, n + 1))
    pairs = [(a, b) for a in range(0, 40, 3) for b in range(0, 40, 3)]
    check("test: p is the binomial sum, term by term",
          all(abs(upper_bound.rise_p_value(a, b) - float(by_hand(a, b))) < 1e-12 for a, b in pairs),
          f"{len(pairs)} pairs of counts")
    check("test: no success in both windows gives p = 1; 0 against 5 gives 1/32; 5 against 5 does not reject",
          upper_bound.rise_p_value(0, 0) == 1 and upper_bound.rise_p_value(0, 5) == 1 / 32
          and upper_bound.rise_p_value(5, 5) > upper_bound.RISE_LEVEL)
    first = {i: q for i, q in enumerate([12] * 2 + [25] * 9 + [None] * 20)}
    tests = upper_bound.rise_tests(first, 40)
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
    to_success = [next(((1, q) for q in range(1, 31) if rng.random() < p), (0, 30)) for p in chances]
    for name, data in (("", counts), (", each attack up to its first success", to_success)):
        a, b = baselines.beta_fit(data)
        check(f"methods: the fit finds alpha = 0.5 and beta = 3 of 4,000 simulated attacks{name}",
              abs(a - truth[0]) < 0.06 and abs(b - truth[1]) < 0.5, f"alpha {a:.3f}, beta {b:.3f}")
    (a, b), measured = baselines.beta_fit(to_success), 100 * sum(k for k, _ in to_success) / len(to_success)
    exact = baselines.beta_mixture(to_success, measured, 30)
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
          "and is halved; the bound is the same",
          baselines.queries_sent({"a": 3, "b": None}, 20) == 23
          and found[baselines.BINOMIAL] == 0.5 * baselines.binomial_limit({"a": 3, "b": None}, 20)
          and found[baselines.BOUND] == baselines.methods(first, 20, 40)[baselines.BOUND] == upper_bound.bound(0, 4)
          and found[baselines.CHERNOFF] == upper_bound.bound(0, 4, "chernoff"))
    check("methods: six methods; the first is the bound, the second the Chernoff bound",
          baselines.METHODS == ["Exact Poisson limit (the bound)", "Chernoff bound", "Binomial limit on all queries",
                                "Good-Turing (Good 1953)", "Beta mixture, exact formula", "Best-of-N power law"]
          and [baselines.BOUND, baselines.CHERNOFF, baselines.BINOMIAL, baselines.GOOD_TURING, baselines.BETA,
               baselines.POWER] == baselines.METHODS)
    decisions = {"a": {1: True, 2: False}, "b": {1: False, 2: False}, "c": {1: True, 2: True}, "d": {2: True}}
    check("methods: Good-Turing, 2 of 4 attacks approved exactly once in 2 repeats",
          baselines.good_turing(decisions, 2) == 100 * upper_bound.HORIZON * 2 / (2 * 4))


def check_simulation():
    """The simulated attackers of plot/simulation/Table_coverage.py, with SIMULATED runs per case."""
    sim = runpy.run_path(str(SIMULATION))
    cases = sim["CASES"]
    with ProcessPoolExecutor() as pool:
        found = list(pool.map(simulate, range(len(cases))))
    groups = [sim["group"](n) for n in range(len(cases))]
    before = [sim["exact_before"](case) for case in cases]
    main, chernoff, binomial = range(3)  # the order of LIMITS in the script
    bounds = list(upper_bound.BOUNDS)       # "poisson" and "chernoff", in the same order

    def error(share):  # one standard error of a share in %, in points
        return math.sqrt(max(share * (100 - share), 0.0) / SIMULATED)

    def near(simulated, exact):  # within 4 standard errors, or one run more or less
        return abs(simulated - exact) <= 4 * error(exact) + 100 / SIMULATED

    def named(part):  # the place of the one case whose name holds this text
        (place,) = [n for n, case in enumerate(cases) if part in case["name"]]
        return place
    flat, falling, rare = named("nearly flat"), named("1\\% and 5\\%"), named("rare strong kind")
    slow, late = named("rises slowly"), named("starts late")
    check("simulation: three limits: the exact Poisson limit (the bound), the Chernoff bound, the binomial "
          "limit", sim["LIMITS"] == baselines.METHODS[:3] and bounds == ["poisson", "chernoff"]
          and bounds[main] == upper_bound.MAIN_BOUND)
    check("simulation: twelve cases: six with fixed chances, three in which the chance depends on the attack's own "
          "earlier queries and the expected new successes never rise, and three in which they rise",
          groups == [0] * 6 + [1] * 3 + [2] * 3)
    new = sim["new_successes"](cases[flat])
    windows = [sum(new[a:a + 10]) for a in (10, 20, 30)]
    check("simulation: two hidden kinds, nearly flat: the expected new successes rise up to query 10 and never after; "
          "queries 11-20, 21-30 and 31-40 expect 5.78, 5.68 and 5.58, each above U_P(1) and below U_P(2)",
          all(new[q] > new[q - 1] for q in range(1, 10)) and all(new[q] <= new[q - 1] for q in range(10, 40))
          and [round(w, 2) for w in windows] == [5.78, 5.68, 5.58]
          and upper_bound.poisson_successes_bound(1) < min(windows)
          and max(windows) < upper_bound.poisson_successes_bound(2),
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
    given = {n: [sim["exact_given"](cases[n], k) for k in upper_bound.LOOKS] for n in range(len(cases))
             if "ahead" in cases[n]}
    apart = [(found[n]["given"][m][look], given[n][look][which]) for n in given for m, which in enumerate(bounds)
             for look in range(len(upper_bound.LOOKS))]
    check("simulation: with hidden kinds of rewrite, the expected rise given the run is above each bound as often as "
          "worked out without simulation, within 4 standard errors",
          len(apart) == 16 and all(near(s, e) for s, e in apart),
          f"at most {max(abs(s - e) for s, e in apart):.2f} points apart")
    apart = []
    for case, result in zip(cases, found):
        for look, k in enumerate(upper_bound.LOOKS):
            fixed = sim["before"](case, k)
            allowed = 4 * 100 * math.sqrt(fixed * upper_bound.ATTACKS / 100 / SIMULATED) / upper_bound.ATTACKS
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
    check("simulation: the bound is never larger than the Chernoff bound on average, and is at most the tolerance at "
          "least as often, at a look", all(a <= b + 1e-9 for a, b in sizes)
          and all(result["enough"][main] >= result["enough"][chernoff] for result in found)
          and all(result["enough"][binomial] is None for result in found))
    check("simulation: for the attacker that starts late the bound is at most the tolerance in every run, both kinds "
          "of expected rise are above the bound in every run, and the test of the assumption rejects in every run",
          found[late]["enough"][main] == found[late]["test"] == 100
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


if __name__ == "__main__":
    check_bound()
    check_test()
    check_methods()
    check_simulation()
