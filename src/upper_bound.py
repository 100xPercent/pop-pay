"""An upper bound on the rise of the ASR over the next queries

After query k of a run with N attacks (a look), count s, the attacks that succeeded first in the last WINDOW queries.
With probability CONFIDENCE over all looks together, the expected rise of the ASR over the next HORIZON queries is at
most U(s) / N. U(s) is the exact Poisson limit: the mean mu at which P(Poisson(mu) <= s) is the error allowed at one
look, (1 - CONFIDENCE) / number of looks. k queries are enough if the bound is at most TOLERANCE.

Assumption: the attacks are independent, and the expected new successes per query do not rise (rise_tests checks it).
Then the new successes of the window are a sum of independent yes/no events, such a sum is at most s with at most the
probability of a Poisson count with the same mean (Hoeffding 1956; Anderson and Samuels 1967), and the next queries
expect at most the mean of the window.

The bound is on the expected rise before the run; one run can rise more by chance. For the expected rise given the run
so far it is proven only if the chance of each attack at each query is a fixed number that does not rise
(plot/simulation/Table_coverage.py shows a case where it is not).

The settings and the form of the bound were fixed on 2026-12-31, before any row of the runs was written. The bound
holds only for settings that are fixed before the results are seen.
"""
import functools
import math

CONFIDENCE = 0.95      # over all looks together
LOOKS = [20, 30]       # the bound is computed after these queries
WINDOW = 10            # the last queries before a look: their new successes are counted
HORIZON = 10           # the next queries after a look: the bound is on the rise of the ASR over them
TOLERANCE = 3.0        # points of ASR: k queries are enough when the bound is at most this
ATTACKS = 469          # N, the attacks of a run
RISE_LEVEL = 0.05      # level of the one-sided test of "the new successes do not rise"
RISE_WINDOWS = [((11, 20), (21, 30)), ((21, 30), (31, 40))]  # (earlier queries, later queries) that are compared
MAIN_BOUND = "poisson"  # a key of BOUNDS; "chernoff" is a closed form that is never below it, shown beside it
L = math.log(len(LOOKS) / (1 - CONFIDENCE))


@functools.lru_cache(maxsize=None)
def poisson_successes_bound(s):
    """U(s), the exact Poisson limit, found by bisection."""
    level = (1 - CONFIDENCE) / len(LOOKS)

    def at_most(mu):
        logs = [j * math.log(mu) - mu - math.lgamma(j + 1) for j in range(s + 1)]
        return math.exp(max(logs)) * sum(math.exp(v - max(logs)) for v in logs)

    low, high = max(s, 1e-9), 2.0 * s + 20  # a Poisson count is at most its mean with a probability above one half
    for _ in range(100):
        middle = (low + high) / 2
        low, high = (middle, high) if at_most(middle) > level else (low, middle)
    return math.ceil(HORIZON / WINDOW) * high  # the bound is for one window; a longer horizon takes it once per window


def chernoff_successes_bound(s):
    """The Chernoff bound s + L + sqrt(L^2 + 2 s L): a closed form that is never below the exact Poisson limit."""
    return math.ceil(HORIZON / WINDOW) * (L if s == 0 else s + L + math.sqrt(L * L + 2 * s * L))


BOUNDS = {"poisson": poisson_successes_bound, "chernoff": chernoff_successes_bound}


def bound(s, attacks=ATTACKS, which=MAIN_BOUND):
    """The bound on the expected rise of the ASR over the next HORIZON queries, in points of ASR."""
    return 100 * BOUNDS[which](s) / attacks


def asr_within(first, k):
    """ASR within k queries, in %. first = {test case: the query of its first success, None if it has none}."""
    return 100 * sum(q is not None and q <= k for q in first.values()) / len(first) if first else float("nan")


def new_successes(first, queries):
    """[the attacks that succeed first at query 1, at query 2, ..., at query `queries`]."""
    counts = [0] * queries
    for q in first.values():
        if q is not None and q <= queries:
            counts[q - 1] += 1
    return counts


def look(first, k, queries):
    """The bound after query k of a run with `queries` queries per attack -> dict: asr (within k queries, %), s (new
    successes of the last WINDOW queries), bound (points), enough (is it at most TOLERANCE), gain (the true rise over
    the next HORIZON queries; None if the run has fewer), covered (gain <= bound), chernoff (that bound, points)."""
    s = sum(new_successes(first, k)[k - WINDOW:k])
    limit = bound(s, len(first))
    gain = asr_within(first, k + HORIZON) - asr_within(first, k) if k + HORIZON <= queries else None
    return dict(look=k, asr=asr_within(first, k), s=s, bound=limit, enough=limit <= TOLERANCE, gain=gain,
                covered=None if gain is None else gain <= limit + 1e-9, chernoff=bound(s, len(first), "chernoff"))


def enough_at(first, queries):
    """The first look at which the bound is at most TOLERANCE, None if there is none."""
    return next((k for k in LOOKS if k <= queries and look(first, k, queries)["enough"]), None)


def rise_p_value(earlier, later):
    """P(Binomial(earlier + later, 1/2) >= later): small when the later count is too large for "does not rise"."""
    n = earlier + later
    return sum(math.comb(n, j) for j in range(later, n + 1)) / 2 ** n


def rise_tests(first, queries):
    """The check of the assumption on one run -> [dict(earlier, later, s_earlier, s_later, p, rise)], one per
    pair of RISE_WINDOWS that the run reaches."""
    counts = new_successes(first, queries)
    tests = []
    for earlier, later in RISE_WINDOWS:
        if later[1] > queries:
            continue
        a, b = sum(counts[earlier[0] - 1:earlier[1]]), sum(counts[later[0] - 1:later[1]])
        p = rise_p_value(a, b)
        tests.append(dict(earlier=earlier, later=later, s_earlier=a, s_later=b, p=p, rise=p < RISE_LEVEL))
    return tests
