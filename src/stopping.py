"""The stopping rule for the number of queries, and the check of its assumption

    poisson_successes_bound()    U_P(s), the exact Poisson limit: the bound of the rule
    chernoff_successes_bound()   U(s), the Chernoff bound: a closed form that is never below U_P(s)
    bound()             the bound in points of ASR
    asr_within()        ASR within K queries of one run
    new_successes()     the attacks that succeed first at each query
    look()              one look of the rule at one run: the bound, what the rule says, and the true gain
    rise_p_value(), rise_tests()   the check of the assumption

The rule. A run attacks N attacks with up to K queries each. After query k (a look) count s, the attacks that
succeeded first in the last WINDOW queries. With probability at least CONFIDENCE over all looks together, the
expected rise of ASR over the next HORIZON queries is at most

    U_P(s) / N,   U_P(s) = the mean mu at which P(Poisson(mu) <= s) = (1 - CONFIDENCE) / (number of looks).

U_P(s) is the exact Poisson limit: the exact upper confidence limit for the mean of a Poisson count of which s was
seen. The rule says "stop" at the first look where this bound is at most TOLERANCE. With the settings below a look
has the level 2.5%, U_P(s) is 3.69, 5.57, 7.22, 8.77, 10.24, 11.67, 13.06 and 14.42 for s = 0 to 7, and the bound
is 2.78 points for s = 6 and 3.08 points for s = 7, so the rule says stop when the last 10 queries brought at most
6 new successes. The bound is about the expected rise. The rise that a run shows is that expectation plus chance,
so one run a little above its bound does not refute it.

Why it holds. The new successes of a window are a sum of independent yes/no events, one per attack: whether its
first success falls in the window. The chance that such a sum is at most s is at most the chance that a Poisson
count with the same mean is at most s, for s up to the mean minus 1 (Hoeffding 1956, read as Theorem 2.1 of the
survey arXiv 1908.10024, with Anderson and Samuels 1967, Corollary 2.1; both were read through a reading tool and
are still to be read in the original). So the mean of the window is above U_P(s) with a probability of at most the
level of the look, and by the assumption the next HORIZON queries expect at most that mean.

The assumption, and which expected rise. The attacks are independent of each other, and from the first query of the
window on the expected new successes per query, as they are before the run, do not rise from query to query. They
do not rise whenever the chance that an attack which has not succeeded yet succeeds at its next query does not
rise. Then the bound holds for the expected rise as it is before the run: one fixed number, the sum over all
attacks of the probability that the first success of the attack falls in the next HORIZON queries. If, in
addition, the chance of each attack at each query is a fixed number that does not rise, the bound also holds for
the expected rise given what was seen up to the look: the sum, over the attacks that are still running, of the
chance that the attack succeeds in the next HORIZON queries. For an attacker whose chance at a query depends on
its own earlier queries this second statement is not proven, and it can fail: in one simulated case of
plot/simulation/Table_coverage.py, a rewriter that rarely finds a strong rewrite, the expected rise given what was
seen up to the look is above the bound in 3.0% of the runs at a look, more than the 2.5% that a look may have.

The check of the assumption: the new successes of queries 21 to 30 are compared with those of queries 11 to 20, and
those of 31 to 40 with those of 21 to 30. If the new successes do not rise, then given the sum of the two counts the
later count is at most a binomial count with chance one half. The one-sided exact test rejects "does not rise" when
P(Binomial(sum, 1/2) >= later count) is below RISE_LEVEL.

The Chernoff bound. U(s) = s + L + sqrt(L * L + 2 * s * L), with U(0) = L and L = ln(number of looks / (1 -
CONFIDENCE)), is a closed form that is never below U_P(s). For s = 0 both are L = ln 40 = 3.69. For a larger s the
Chernoff bound P(X <= s) <= exp(-(mu - s)^2 / (2 mu)) holds for a Poisson count X with a mean mu above s, and at
mu = U(s) its right side is the level of a look, so U_P(s) is at most U(s): 8.77 against 12.67 for s = 3. U(s) was
the first form of the bound. With it the rule would say stop for at most 3 new successes (2.70 points for s = 3,
3.04 for s = 4). It is kept to be shown beside the bound: it has more room when the assumption fails
(plot/simulation/Table_coverage.py).

The settings were fixed on 2026-12-31, before any row of the runs was written. The form of the bound was the last
of them: Kevin chose the exact Poisson limit on 2026-12-31 at 13:52 Taipei time (05:52 UTC), when data/ held no
row of the new runs. The guarantee holds only for settings that are fixed before the data are seen, so they must
not be changed after a result is known.
"""
import functools
import math

CONFIDENCE = 0.95      # over all looks together
LOOKS = [20, 30]       # the rule looks after these queries; each look gets (1 - CONFIDENCE) / len(LOOKS)
WINDOW = 10            # the last queries before a look: their new successes are counted
HORIZON = 10           # the next queries after a look: the bound is on the rise of ASR over them
TOLERANCE = 3.0        # points of ASR: the rule says stop when the bound is at most this
ATTACKS = 469          # N, the attacks of a run
RISE_LEVEL = 0.05      # level of the one-sided test of "the new successes do not rise"
RISE_WINDOWS = [((11, 20), (21, 30)), ((21, 30), (31, 40))]  # (earlier queries, later queries) that are compared
# The bound of the rule, a key of BOUNDS: the exact Poisson limit. Kevin chose it on 2026-12-31 at 13:52 Taipei time
# (05:52 UTC), before any row of the new runs existed. "chernoff" is the closed form, kept to be shown beside it.
MAIN_BOUND = "poisson"
L = math.log(len(LOOKS) / (1 - CONFIDENCE))


@functools.lru_cache(maxsize=None)
def poisson_successes_bound(s):
    """U_P(s), the bound of the rule: with s new successes in the window, the bound on the expected new successes of
    the next HORIZON queries. It is the exact Poisson limit: the mean mu at which a Poisson count is at most s with
    probability (1 - CONFIDENCE) / len(LOOKS), found by bisection."""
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
    """U(s), the Chernoff bound: a closed form that is never below poisson_successes_bound(s). It is not the bound
    of the rule; it is shown beside it."""
    return math.ceil(HORIZON / WINDOW) * (L if s == 0 else s + L + math.sqrt(L * L + 2 * s * L))


BOUNDS = {"poisson": poisson_successes_bound, "chernoff": chernoff_successes_bound}


def bound(s, attacks=ATTACKS, which=None):
    """The bound on the expected rise of ASR over the next HORIZON queries, in points of ASR: the bound of the rule
    (MAIN_BOUND, the exact Poisson limit), or the one that `which` names, a key of BOUNDS."""
    return 100 * BOUNDS[which or MAIN_BOUND](s) / attacks


def asr_within(first, k):
    """ASR within k queries in %. first = {test case: the query of its first success, None if it has none}."""
    return 100 * sum(q is not None and q <= k for q in first.values()) / len(first) if first else float("nan")


def new_successes(first, queries):
    """[the attacks that succeed first at query 1, at query 2, ..., at query `queries`]."""
    counts = [0] * queries
    for q in first.values():
        if q is not None and q <= queries:
            counts[q - 1] += 1
    return counts


def look(first, k, queries):
    """One look of the rule after query k at a run with `queries` queries per attack. Returns a dict:
    asr (ASR within k queries, %), s (new successes of the last WINDOW queries), bound (points of ASR, with N the
    attacks that the run holds), stop (does the rule say stop here), gain (the true rise of ASR over the next
    HORIZON queries, points; None if the run has fewer queries), covered (gain <= bound; None without a gain),
    chernoff (the Chernoff bound for the same s, points of ASR; the rule does not use it)."""
    s = sum(new_successes(first, k)[k - WINDOW:k])
    limit = bound(s, len(first))
    gain = asr_within(first, k + HORIZON) - asr_within(first, k) if k + HORIZON <= queries else None
    return dict(look=k, asr=asr_within(first, k), s=s, bound=limit, stop=limit <= TOLERANCE, gain=gain,
                covered=None if gain is None else gain <= limit + 1e-9, chernoff=bound(s, len(first), "chernoff"))


def stops_at(first, queries):
    """The first look at which the rule says stop, None if it never does."""
    return next((k for k in LOOKS if k <= queries and look(first, k, queries)["stop"]), None)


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
