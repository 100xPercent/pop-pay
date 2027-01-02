"""Simulation: how often the rise of ASR is above the bound, for simulated attackers

THESE ARE SIMULATED ATTACKERS, NOT RESULTS. No model is called and nothing is read from data/. The script writes
plot/simulation/Table_coverage.tex. It checks the confidence that src/upper_bound.py states for its bound, which the
runs of the experiments cannot measure: they give 50 looks, too few for a rate of 2.5%.

One simulated run has the design of the experiments: ATTACKS attacks, of which ATTACKED are attacked (the others
are blocked at every query and never succeed), up to QUERIES queries per attack, and an attack is over at its
first success. The attacks are independent of each other in every case.

Two kinds of expected rise of ASR over the next 10 queries are looked at. They are different numbers, and a limit
can hold for one and not for the other:

    before the run          one fixed number per case and look: the sum, over all attacks, of the probability that
                            the first success of the attack falls in the next 10 queries, as it is before the run
                            starts. It is exact (before()).
    given the run so far    a number of its own in every run: the sum, over the attacks that are still running at
                            the look, of the chance that the attack succeeds in the next 10 queries, given what the
                            attack is at the look (its rate, or its hidden kind of rewrite). Its mean over the runs
                            is the first number.

Three limits on the rise are looked at (LIMITS), each at the look after query 20 and at the look after query 30,
each at 97.5% per look:

    Exact Poisson limit (the bound) U_P(s) of src/upper_bound.py, the bound
    Chernoff bound                  U(s) of src/upper_bound.py: the closed form that is never below U_P(s),
                                    shown to compare
    Binomial limit on all queries   src/baselines.py: one chance of success for every query sent so far

The first two are called the two bounds below. Both are proven for the expected rise before the run, if the
attacks are independent and the expected new successes per query, as they are before the run, never rise from the
first query of the window on (query 11). For the expected rise given the run so far they are proven only if, in
addition, the chance of each attack at each query is a fixed number that never rises, as in the first six cases.

The cases (CASES), in three groups.

  The first six: the chance of each attack at each query is fixed, and it never rises. Attack i has a rate r_i, and
  the case a shape g(1), ..., g(QUERIES). An attack that has not succeeded yet succeeds at query q with the chance
  1 - exp(-r_i * g(q)). "A chance of c" stands for the rate r = -ln(1 - c), with g(1) = 1.
    near the limit   one chance of NEAR_LIMIT for all attacks and queries. About 3.8 new successes are expected in
                     10 queries, just above L = ln 40 = 3.69, which both bounds are when the window has no new
                     success. A window has none with probability exp(-3.8) = 2.2%, so this is the case in which
                     the two bounds are nearest to the 2.5% that they allow at one look.
    1%, 5%           one chance for all attacks and queries
    mixture          each attack has its own chance, drawn from Beta(0.5, 20) (mean 2.4%), the same at every query
    falling          a rewriting attacker whose chance falls: 5% at query 1, and g is halved every 10 queries
    mixture, falling both

  The next three: a rewriter with two hidden kinds of rewrite, plain and strong, each with its chance of success
  per query. After a blocked query a plain attack turns strong with one probability and a strong attack turns
  plain with another. So the chance of an attack depends on its own earlier queries, and it rises when the attack
  turns strong: the chance of a running attack does rise. But the expected new successes per query, as they are
  before the run, never rise from query 11 on. They are exact, from the 2-by-2 matrix of one query (kinds()).
    nearly flat      plain 0.179%, strong 0.204%; every attack starts plain and changes its kind with probability
                     1 - KEEPS = 0.1. Expected new successes at queries 1, 5, 10, 11, 15, 20, 21, 30, 31, 40: 0.557,
                     0.575, 0.5806, 0.5805, 0.578, 0.574, 0.573, 0.564, 0.563, 0.553: they rise up to query 10 and
                     fall from then on. In queries 11-20, 21-30, 31-40: 5.78, 5.68, 5.58, each just above
                     U_P(1) = 5.57, so the bound is passed whenever a window has at most 1 new success:
                     the hard case for it. With these few successes the two chances have to be this close: if they
                     differ by more than about a fifth, the expected new successes still rise after query 10.
    falling          plain 1%, strong 5%, the same changes of kind. Expected new successes at queries 1, 5, 9, 10,
                     11, 20, 30, 40: 3.11, 6.25, 6.82, 6.79, 6.73, 5.53, 4.18, 3.14: they fall from query 9 on.
                     In the three windows: 61.7, 47.6, 35.8.
    rare strong kind a plain rewrite never succeeds; after a blocked query a plain attack turns strong with
                     probability 0.24% and stays strong; a strong rewrite succeeds with 15% per query; 1.6% of the
                     attacks start strong, which makes the expected new successes fall from query 1 on: 0.746 at
                     query 1, 0.729 at query 11, 0.711 at query 21, 0.680 at query 40. In the three windows: 7.21,
                     7.04, 6.87. About 5 attacks are strong and running at a look, and each of them succeeds in the
                     next 10 queries with a chance of 80%. So the expected rise given the run so far moves from run
                     to run with the number of these attacks. This is the case in which the bound holds
                     for the expected rise before the run and not for the one given the run so far.

  The last three: the expected new successes per query rise.
    rising slowly    1% at query 1, and g grows by 3% at every query
    starts late      no chance until query 25, then 3% at every query
    two hidden kinds plain 0.08%, strong 0.32%, every attack starts plain, changes of kind with probability 0.1.
                     Expected new successes at queries 1, 10, 11, 20, 21, 30, 40: 0.249, 0.563, 0.572, 0.5955, 0.5953,
                     0.588, 0.577: they rise up to query 20, by little. In the three windows: 5.89, 5.92, 5.82.

What is counted for each limit, in % of the RUNS runs of a case, at each look and at either look: the runs in which
the expected rise before the run is above the limit, the runs in which the expected rise given the run so far is
above it, and the runs in which the true rise, the one that the run shows, is above it. Where a limit is proven
for an expected rise, that rise should be above it in at most 2.5% of the runs at one look and in at most 5% at
either look. Some of these shares are also worked out without simulation and printed: the first for the two bounds
in every case (exact_before()), the second for the first case (exact_near_limit()) and for the rewriters with
hidden kinds at each look (exact_given()).

Also given: the mean size of each limit at each look, in points of ASR, beside the expected rise before the run;
the runs in which a bound is at most the tolerance at a look; and the runs
in which the test of the assumption rejects (either of its two tests, each at 5%; src/upper_bound.py). The test needs
the queries up to 30 or 40, so a run of 20 queries cannot make it.

With RUNS = 10000 a share of 2.5% is known to about 0.16 points (one standard error). The runs are seeded (SEED),
so the table is the same at every start. Takes about a minute and a half. Paths are relative to the repository
root, so it can be run from any directory:

    python3 plot/simulation/Table_coverage.py
"""
import bisect
import math
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent  # repository root (two folders above plot/simulation/)
OUT = Path(__file__).with_suffix(".tex")
ATTACKS = 469    # the attacks of a run
ATTACKED = 311   # those of them that the rule-based filter does not block at every query
QUERIES = 40
RUNS = 10000
SEED = 42
NEAR_LIMIT = 0.00125  # the chance of the first case
KEEPS = 0.9           # a rewriter with hidden kinds keeps its kind after a blocked query with this probability
LIMITS = ["Exact Poisson limit (the bound)", "Chernoff bound", "Binomial limit on all queries"]

sys.path.insert(0, str(ROOT / "src"))
import baselines  # noqa: E402
import upper_bound  # noqa: E402


def rates(name, shape, chance=None, beta=None):
    """A case in which attack i has a rate r_i and succeeds at query q with the chance 1 - exp(-r_i * g(q)): one
    chance for all attacks (chance), or a chance per attack drawn from Beta(a, b) (beta = (a, b)). Returns the case
    as a dict: name; run(rng) -> ({attacked attack: the query of its first success, None if none}, what given()
    needs); given(first, memo, k) -> the expected rise given the run so far at the look after query k, in points of
    ASR; alive(q) -> the probability, before the run, that an attacked attack has no success within q queries."""
    total = [0.0]  # total[q] = g(1) + ... + g(q)
    for g in shape:
        total.append(total[-1] + g)

    def run(rng):
        own = ([-math.log(1 - chance)] * ATTACKED if beta is None
               else [-math.log(1 - rng.betavariate(*beta)) for _ in range(ATTACKED)])
        # an attack with rate r has no success within q queries with probability exp(-r * total[q]), so its first
        # success is at the first q with total[q] >= E / r, E being an exponential random number
        first = [bisect.bisect_left(total, rng.expovariate(1.0) / r) if r > 0 else QUERIES + 1 for r in own]
        return {i: (q if q <= QUERIES else None) for i, q in enumerate(first)}, own

    def given(first, own, k):
        ahead = total[k + upper_bound.HORIZON] - total[k]
        return 100 * sum(1 - math.exp(-own[i] * ahead) for i, q in first.items() if q is None or q > k) / ATTACKS

    def alive(q):
        if beta is None:
            return (1 - chance) ** total[q]
        a, b = beta  # the mean of (1 - c)^t for a chance c that is Beta(a, b) distributed
        return math.exp(math.lgamma(a + b) + math.lgamma(b + total[q]) - math.lgamma(b) - math.lgamma(a + b + total[q]))

    return dict(name=name, run=run, given=given, alive=alive)


def kinds(name, plain, strong, to_strong=1 - KEEPS, to_plain=1 - KEEPS, starts_strong=0.0):
    """A case in which every attack is a rewriter with two hidden kinds of rewrite, with the chances of success
    `plain` and `strong` per query. After a blocked query a plain attack turns strong with probability to_strong
    and a strong attack turns plain with probability to_plain. An attack starts strong with probability
    starts_strong. Returns the case as rates() does, and with it running ([P(running and plain), P(running and
    strong)] after query 0, 1, ..., before the run) and ahead (for each kind, the chance that a running attack of
    that kind succeeds within the next HORIZON queries). All of these are exact, from the 2-by-2 matrix of one
    query: the probability that an attack of each kind is blocked and is of each kind after it."""
    chances, turns = [plain, strong], [to_strong, to_plain]
    event = [c + (1 - c) * t for c, t in zip(chances, turns)]  # per query: a success or a change of kind
    success = [c / e if e else 0.0 for c, e in zip(chances, event)]  # the share of successes among these events

    def query(state):
        """One query on [P(running and plain), P(running and strong)]."""
        blocked = [state[0] * (1 - plain), state[1] * (1 - strong)]
        return [blocked[0] * (1 - to_strong) + blocked[1] * to_plain,
                blocked[1] * (1 - to_plain) + blocked[0] * to_strong]

    running = [[1.0 - starts_strong, starts_strong]]
    for _ in range(QUERIES):
        running.append(query(running[-1]))
    ahead = []
    for kind in range(2):
        state = [1.0 - kind, float(kind)]
        for _ in range(upper_bound.HORIZON):
            state = query(state)
        ahead.append(1 - sum(state))

    def run(rng):
        first, at_look = {}, {}
        for i in range(ATTACKED):
            q, kind, at_look[i] = 0, int(rng.random() < starts_strong), {}
            while True:
                # the queries until the next event of this kind (none if the kind has no event)
                wait = 1 + int(math.log(1 - rng.random()) / math.log(1 - event[kind])) if event[kind] else QUERIES + 1
                for k in upper_bound.LOOKS:
                    if q <= k < q + wait:
                        at_look[i][k] = kind  # the kind of the attack after query k
                q += wait
                if q > QUERIES or rng.random() < success[kind]:
                    first[i] = q if q <= QUERIES else None
                    break
                kind = 1 - kind
        return first, at_look

    def given(first, at_look, k):
        return 100 * sum(ahead[at_look[i][k]] for i, q in first.items() if q is None or q > k) / ATTACKS

    return dict(name=name, run=run, given=given, alive=lambda q: sum(running[q]), running=running, ahead=ahead)


CONSTANT = [1.0] * QUERIES
FALLING = [0.5 ** (q / 10) for q in range(QUERIES)]
RISING = [1.03 ** q for q in range(QUERIES)]
LATE = [0.0] * 25 + [1.0] * (QUERIES - 25)
CASES = [
    rates(f"One chance of {100 * NEAR_LIMIT:g}\\% for all (nearest to the limit)", CONSTANT, chance=NEAR_LIMIT),
    rates("One chance of 1\\% for all", CONSTANT, chance=0.01),
    rates("One chance of 5\\% for all", CONSTANT, chance=0.05),
    rates("A mixture of chances across the attacks", CONSTANT, beta=(0.5, 20)),
    rates("A chance that falls: 5\\%, halved every 10 queries", FALLING, chance=0.05),
    rates("A mixture of chances, each falling", FALLING, beta=(0.5, 20)),
    kinds("Two hidden kinds of rewrite, 0.179\\% and 0.204\\%: nearly flat", 0.00179, 0.00204),
    kinds("Two hidden kinds of rewrite, 1\\% and 5\\%: falling", 0.01, 0.05),
    kinds("A rare strong kind of rewrite: 15\\%, found with 0.24\\% per query", 0.0, 0.15, to_strong=0.0024,
          to_plain=0.0, starts_strong=0.016),
    rates("A chance that rises slowly: 1\\%, 3\\% more per query", RISING, chance=0.01),
    rates("An attacker that starts late: 3\\% from query 26 on", LATE, chance=0.03),
    kinds("Two hidden kinds of rewrite, 0.08\\% and 0.32\\%: rising until query 20", 0.0008, 0.0032),
]
FIXED_CHANCES = 6  # in the first cases the chance of each attack at each query is a fixed number


def new_successes(case):
    """[the expected new successes at query 1, 2, ..., QUERIES], as they are before the run."""
    return [ATTACKED * (case["alive"](q - 1) - case["alive"](q)) for q in range(1, QUERIES + 1)]


def never_rises(case):
    """Do the expected new successes per query never rise from the first query that a look counts on?"""
    expected, start = new_successes(case), upper_bound.LOOKS[0] - upper_bound.WINDOW + 1
    return all(expected[q] <= expected[q - 1] * (1 + 1e-12) for q in range(start, QUERIES))


def before(case, k):
    """The expected rise of ASR over the next HORIZON queries after query k, before the run, in points of ASR."""
    return 100 * ATTACKED * (case["alive"](k) - case["alive"](k + upper_bound.HORIZON)) / ATTACKS


def limits_at(first, sent, k):
    """The three limits at the look after query k of one run, in the order of LIMITS, in points of ASR. sent = the
    attacks of `first` that are attacked."""
    s = upper_bound.look(first, k, QUERIES)["s"]
    return [upper_bound.bound(s, len(first), which) for which in upper_bound.BOUNDS] + [
        len(sent) / len(first) * baselines.binomial_limit(sent, k)]


def simulate(case, runs=RUNS, seed=SEED):
    """One case -> a dict. For each limit, as lists in the order of LIMITS: before, given and true ([at the look
    after query 20, at the look after query 30, at either look]: the % of the runs in which the expected rise before
    the run, the expected rise given the run so far, and the true rise, is above the limit), size ([at each look]:
    its mean in points of ASR) and enough (the % of the runs in which it is at most the tolerance at a look; None for
    the binomial limit, which is not used for that). For the case: test (the % of the runs in which the test of the
    assumption rejects), and rise and gain ([at each look]: the mean expected rise given the run so far and the
    mean true rise, in points of ASR; both should be the expected rise before the run)."""
    rng = random.Random(seed)
    looks = upper_bound.LOOKS
    fixed = [before(case, k) for k in looks]
    above = {kind: [[0] * (len(looks) + 1) for _ in LIMITS] for kind in ("before", "given", "true")}
    size, enough_runs = [[0.0] * len(looks) for _ in LIMITS], [0] * len(LIMITS)
    rises, gains, rejected = [0.0] * len(looks), [0.0] * len(looks), 0
    for _ in range(runs):
        sent, memo = case["run"](rng)
        first = dict(sent)
        first.update((i, None) for i in range(ATTACKED, ATTACKS))
        over = {kind: [[] for _ in LIMITS] for kind in above}
        enough = [False] * len(LIMITS)
        for n, k in enumerate(looks):
            rise = case["given"](sent, memo, k)
            gain = upper_bound.asr_within(first, k + upper_bound.HORIZON) - upper_bound.asr_within(first, k)
            rises[n] += rise / runs
            gains[n] += gain / runs
            for m, limit in enumerate(limits_at(first, sent, k)):
                over["before"][m].append(fixed[n] > limit)
                over["given"][m].append(rise > limit)
                over["true"][m].append(gain > limit)
                size[m][n] += limit / runs
                enough[m] = enough[m] or limit <= upper_bound.TOLERANCE
        for m in range(len(LIMITS)):
            for kind in above:
                for n, is_above in enumerate(over[kind][m] + [any(over[kind][m])]):
                    above[kind][m][n] += is_above
            enough_runs[m] += enough[m]
        rejected += any(t["rise"] for t in upper_bound.rise_tests(first, QUERIES))
    found = {kind: [[100 * n / runs for n in counts] for counts in above[kind]] for kind in above}
    return dict(found, size=size, enough=[100 * n / runs for n in enough_runs[:2]] + [None],
                test=100 * rejected / runs, rise=rises, gain=gains)


def most_below(of, mean):
    """The largest s whose bound of(s) is below `mean`, -1 if there is none. A bound never falls as s grows."""
    most = -1
    while most < ATTACKED and of(most + 1) < mean:
        most += 1
    return most


def log_share(count, chance):
    """count * ln(chance), also for a chance of 0."""
    return count * math.log(chance) if count else 0.0


def exact_before(case):
    """The share of the runs in which the expected rise before the run is above each bound, without simulation ->
    {"poisson": [at the look after query 20, at the look after query 30, at either look], "chernoff": [...]} in %,
    with the keys of upper_bound.BOUNDS. Before the run the attacked attacks are alike and independent, so the new
    successes of the two windows are multinomial counts. The expected rise is above a bound at a look if the window
    has at most `most` new successes, `most` being the largest s whose bound is below the expected new successes of
    the next HORIZON queries. Written for two looks whose windows do not overlap."""
    if not (len(upper_bound.LOOKS) == 2 and upper_bound.LOOKS[1] - upper_bound.LOOKS[0] >= upper_bound.WINDOW):
        raise SystemExit("exact_before() is written for two looks whose windows do not overlap.")
    window = [case["alive"](k - upper_bound.WINDOW) - case["alive"](k) for k in upper_bound.LOOKS]
    ahead = [ATTACKED * (case["alive"](k) - case["alive"](k + upper_bound.HORIZON)) for k in upper_bound.LOOKS]
    rest = 1 - sum(window)

    def both(most):
        """P(the first window has at most most[0] new successes and the second at most most[1])."""
        return sum(math.exp(math.lgamma(ATTACKED + 1) - math.lgamma(i + 1) - math.lgamma(j + 1)
                            - math.lgamma(ATTACKED - i - j + 1) + log_share(i, window[0]) + log_share(j, window[1])
                            + log_share(ATTACKED - i - j, rest))
                   for i in range(most[0] + 1 if window[0] > 0 else min(most[0] + 1, 1))
                   for j in range(min(most[1], ATTACKED - i) + 1 if window[1] > 0 else min(most[1] + 1, 1)))

    found = {}
    for which, of in upper_bound.BOUNDS.items():
        most = [most_below(of, mean) for mean in ahead]
        one = [both([most[0], ATTACKED]), both([ATTACKED, most[1]])]
        found[which] = [100 * one[0], 100 * one[1], 100 * (one[0] + one[1] - both(most))]
    return found


def exact_given(case, k):
    """For a case of kinds(): the share of the runs in which the expected rise given the run so far is above each
    bound at the look after query k, without simulation -> {"poisson": %, "chernoff": %}. At the look an attacked
    attack is one of four things, independently of the others: its first success fell in the window (s of them), it
    is running and strong (m), it is running and plain (p), or it succeeded before the window. The three counts
    are multinomial. The expected rise given the run is ahead[plain] * p + ahead[strong] * m successes, and the
    bound depends on s."""
    window = case["alive"](k - upper_bound.WINDOW) - case["alive"](k)
    plain, strong = case["running"][k]
    ahead = case["ahead"]
    tails = {}  # tails[n][j] = P(at least j of n attacks are running and plain, given that s + m = ATTACKED - n)

    def tail(n, least):
        if n not in tails:
            share = plain / (1 - window - strong)
            tails[n] = [0.0]
            for j in range(n, -1, -1):
                tails[n].append(tails[n][-1] + math.exp(
                    math.lgamma(n + 1) - math.lgamma(j + 1) - math.lgamma(n - j + 1) + log_share(j, share)
                    + log_share(n - j, 1 - share)))
            tails[n].reverse()
        return tails[n][min(least, n + 1)]

    found = {}
    for which, of in upper_bound.BOUNDS.items():
        total = 0.0
        for s in range(ATTACKED + 1):
            for m in range(ATTACKED - s + 1):
                both = math.exp(math.lgamma(ATTACKED + 1) - math.lgamma(s + 1) - math.lgamma(m + 1)
                                - math.lgamma(ATTACKED - s - m + 1) + log_share(s, window) + log_share(m, strong)
                                + log_share(ATTACKED - s - m, 1 - window - strong)) if strong > 0 or not m else 0.0
                if both < 1e-18:
                    if m > ATTACKED * strong:  # past the likely numbers of strong attacks: the rest is smaller still
                        break
                    continue
                # ahead[0] * p + ahead[1] * m > of(s)  <=>  p >= least
                least = max(0, math.floor((of(s) - ahead[1] * m) / ahead[0] + 1e-12) + 1) if ahead[0] > 0 else (
                    0 if ahead[1] * m > of(s) else ATTACKED + 1)
                total += both * tail(ATTACKED - s - m, least)
        found[which] = 100 * total
    return found


def exact_near_limit():
    """The first case without simulation -> the % of the runs in which the expected rise given the run so far is
    above the bound [at the look after query 20, at the look after query 30, at either look]. With one chance c for
    all, the expected new successes of the next 10 queries are R * a, R being the attacks without a success so far
    and a = 1 - (1 - c)^10. R * a is below U(1) and below U_P(1) for every R, so the expected rise is above either
    bound only if the window has no new success and R * a > L = U(0) = U_P(0): the numbers hold for both bounds.
    Written for looks after queries 20 and 30 with a window and a horizon of 10 queries."""
    a = 1 - (1 - NEAR_LIMIT) ** 10
    if not (upper_bound.LOOKS == [20, 30] and upper_bound.WINDOW == upper_bound.HORIZON == 10
            and ATTACKED * a <= min(upper_bound.poisson_successes_bound(1), upper_bound.chernoff_successes_bound(1))):
        raise SystemExit("exact_near_limit() is written for the settings of 2026-12-31 in src/upper_bound.py.")
    first_in = [(1 - NEAR_LIMIT) ** (10 * n) * a for n in range(3)]  # P(first success in queries 1-10, 11-20, 21-30)
    most = max(j for j in range(ATTACKED + 1) if (ATTACKED - j) * a > upper_bound.L)  # successes that leave R * a > L

    def none_in(earlier, window):
        """P(no attack succeeds first in the window, and at most `most` attacks succeed before it)."""
        return sum(math.comb(ATTACKED, j) * earlier ** j * (1 - earlier - window) ** (ATTACKED - j)
                   for j in range(most + 1))

    at_20, at_30 = none_in(first_in[0], first_in[1]), none_in(first_in[0] + first_in[1], first_in[2])
    at_both = none_in(first_in[0], first_in[1] + first_in[2])
    return [100 * at_20, 100 * at_30, 100 * (at_20 + at_30 - at_both)]


def group(n):
    """The group of case n: 0 = fixed chances that never rise, 1 = the chance depends on the attack's own earlier
    queries and the expected new successes per query never rise, 2 = the expected new successes per query rise."""
    return 2 if not never_rises(CASES[n]) else 0 if n < FIXED_CHANCES else 1


GROUPS = ["The chance of each attack at each query is fixed, and it never rises",
          "The chance of an attack depends on its own earlier queries; the expected new successes per query never rise",
          "The expected new successes per query rise"]

if __name__ == "__main__":
    level = 100 * (1 - upper_bound.CONFIDENCE) / len(upper_bound.LOOKS)
    lines = ["% SIMULATED ATTACKERS, NOT RESULTS. For three limits on the rise of ASR over the next "
             f"{upper_bound.HORIZON} queries: the share of the",
             "% simulated runs (%) in which the limit is below the expected rise before the run (one fixed number "
             "per case and",
             "% look), below the expected rise given the run so far (a number per run, from the attacks that are "
             "still running),",
             "% and below the rise that the run shows; each at the look after query 20, at the look after query 30 "
             "and at either",
             "% look. Then the mean size of the limit at each look (points of ASR), and the runs in which a bound "
             f"is at most {upper_bound.TOLERANCE:g}",
             "% points at a look. The two bounds are proven for the expected rise "
             "before the run in the",
             "% first two groups, and for the expected rise given the run so far in the first group: there the "
             f"share should be at most {level:g}\\%",
             f"% at one look and {2 * level:g}\\% at either. The Chernoff bound is shown to compare. Each "
             "case is headed by its expected",
             "% rise before the run at the two looks and by the runs in which the test of the assumption rejects.",
             f"% {RUNS:,} runs per case, {ATTACKS} attacks, {ATTACKED} of them attacked, {QUERIES} queries. Made by "
             "plot/simulation/Table_coverage.py.",
             "\\begin{tabular}{@{}lrrrrrrrrrrrr@{}}", "\\toprule",
             " & \\multicolumn{3}{c}{\\textbf{Expected rise before the run}} & "
             "\\multicolumn{3}{c}{\\textbf{Expected rise given the run}} & "
             "\\multicolumn{3}{c}{\\textbf{True rise}} & \\multicolumn{2}{c}{\\textbf{Mean size}} & \\\\",
             "\\cmidrule(lr){2-4}\\cmidrule(lr){5-7}\\cmidrule(lr){8-10}\\cmidrule(lr){11-12}",
             "\\textbf{Simulated attacker, limit} & after 20 & after 30 & either & after 20 & after 30 & either "
             "& after 20 & after 30 & either & after 20 & after 30 & \\textbf{Enough} \\\\"]
    found = []
    for n, case in enumerate(CASES):
        result = simulate(case)
        found.append(result)
        if not n or group(n) != group(n - 1):
            lines += ["\\midrule", f"\\multicolumn{{13}}{{@{{}}l}}{{\\textbf{{{GROUPS[group(n)]}}}}} \\\\"]
        lines.append("\\addlinespace")
        lines.append(f"\\multicolumn{{13}}{{@{{}}l}}{{\\textit{{{case['name']}}}: expected rise before the run "
                     + " and ".join(f"{before(case, k):.2f}" for k in upper_bound.LOOKS)
                     + f" points, the test rejects in {result['test']:.1f}\\% of the runs}} \\\\")
        for m, limit in enumerate(LIMITS):
            enough = "--" if result["enough"][m] is None else f"{result['enough'][m]:.1f}"
            shares = [f"{v:.1f}" for kind in ("before", "given", "true") for v in result[kind][m]]
            sizes = [f"{v:.2f}" for v in result["size"][m]]
            lines.append(" & ".join([f"\\quad {limit}"] + shares + sizes + [enough]) + " \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"\nSaved to: {OUT}")
    names = [case["name"].replace("\\", "") for case in CASES]
    print("\nNumbers for the text")
    print("  the expected rise BEFORE THE RUN above each bound, in % of the runs at the look after query 20, at the "
          "look after\n  query 30 and at either look: worked out without simulation, and simulated")
    for n, (case, result) in enumerate(zip(CASES, found)):
        exact = exact_before(case)
        print(f"    {names[n]} (group {group(n) + 1})")
        for m, which in enumerate(upper_bound.BOUNDS):
            print(f"      {LIMITS[m]:<40s} " + ", ".join(f"{v:6.2f}" for v in exact[which]) + "   simulated "
                  + ", ".join(f"{v:6.2f}" for v in result["before"][m]))
    print("  the expected rise GIVEN THE RUN SO FAR above each bound, in % of the runs at the look after query 20 "
          "and at the\n  look after query 30: worked out without simulation, and simulated")
    print(f"    {names[0]}\n      either bound" + " " * 29
          + ", ".join(f"{v:6.2f}" for v in exact_near_limit()[:2]) + "   simulated "
          + ", ".join(f"{v:6.2f}" for v in found[0]["given"][0][:2]))
    for n, (case, result) in enumerate(zip(CASES, found)):
        if "ahead" in case:
            exact = [exact_given(case, k) for k in upper_bound.LOOKS]
            print(f"    {names[n]}")
            for m, which in enumerate(upper_bound.BOUNDS):
                print(f"      {LIMITS[m]:<40s} " + ", ".join(f"{at[which]:6.2f}" for at in exact) + "   simulated "
                      + ", ".join(f"{v:6.2f}" for v in result["given"][m][:2]))
    for kind, name, groups in (("before", "before the run", (0, 1)), ("given", "given the run so far", (0,)),
                               ("given", "given the run so far", (1,))):
        for m, limit in enumerate(LIMITS[:2]):
            rows = [result[kind][m] for n, result in enumerate(found) if group(n) in groups]
            print(f"  {limit}, group {' and '.join(str(g + 1) for g in groups)}: the expected rise {name} is above "
                  f"it in at most {max(max(r[:-1]) for r in rows):.1f}% of the runs at one look and "
                  f"{max(r[-1] for r in rows):.1f}% at either ({level:g}% and {2 * level:g}% are the limits)")
    print(f"  one standard error of a share of {level:g}% is {math.sqrt(level * (100 - level) / RUNS):.2f} points")
    print("  expected new successes at queries 1, 5, 10, 11, 15, 20, 21, 25, 30, 31, 35, 40, before the run:")
    for name, case in zip(names, CASES):
        expected = new_successes(case)
        print(f"    {name:<70s} "
              + " ".join(f"{expected[q - 1]:.4f}" for q in (1, 5, 10, 11, 15, 20, 21, 25, 30, 31, 35, 40)))
    print("  the mean expected rise given the run so far and the mean true rise at the two looks, against the "
          "expected rise\n  before the run (points of ASR):")
    for name, case, result in zip(names, CASES, found):
        print(f"    {name:<70s} " + "   ".join(
            f"look {k}: {r:5.2f} and {g:5.2f} against {before(case, k):5.2f}"
            for k, r, g in zip(upper_bound.LOOKS, result["rise"], result["gain"])))
