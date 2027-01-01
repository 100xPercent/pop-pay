"""Other methods for the question of src/upper_bound.py: how far can the ASR still rise over the next HORIZON queries?

    binomial_limit()   the exact (Clopper-Pearson) upper limit of one chance of success for all queries so far; without
                       a success it is the "rule of three"
    good_turing()      HORIZON * Q1 / k, with Q1 the attacks approved in exactly one of the first k repeats (Good 1953;
                       STADS, arXiv 1803.02130, uses f1 / n in the same way). Only for exp2, where every attack is sent
                       at every repeat.
    beta_mixture()     the chance of success of an attack is Beta distributed: fit by maximum likelihood, forecast by
                       the exact formula (SABER, arXiv 2601.22636v2, Theorem 3.1 and Eq. 9-10; not its named estimators
                       SABER-Plugin and SABER-Anchored, which are for large N)
    power_law()        -log ASR(N) = a N^(-b), fitted as a line in log-log without the first five N (Best-of-N
                       Jailbreaking, arXiv 2412.03556v2, Section 4.1; here without its bootstrap, as there is one run)

Every method gives points of ASR over all attacks. The bound, the Chernoff bound and the binomial limit come with a
confidence, the other three are estimates. The attacks that the rule-based filter blocks at every query are never sent
to the guardrail LLM, so the methods that count queries or fit a curve leave them out.
"""
import collections
import math

import upper_bound

LEVEL = (1 - upper_bound.CONFIDENCE) / len(upper_bound.LOOKS)  # the error allowed at one look: 0.025
SKIPPED = 5       # power law: the first N that are left out of the fit
GRID = 10         # beta_fit: grid points on each side of the centre, for log alpha and for log beta
REFINEMENTS = 8   # beta_fit: times the grid is laid again around its best point, three times finer


def binomial_upper(successes, trials, level=LEVEL):
    """The exact upper limit of a chance p: the p at which `successes` or fewer in `trials` has probability
    `level`. Found by Newton steps on p, each kept between a p that is too low and one that is too high."""
    if successes >= trials:
        return 1.0
    if successes == 0:
        return 1 - level ** (1 / trials)
    choose = math.lgamma(trials + 1) - math.lgamma(successes + 1) - math.lgamma(trials - successes + 1)

    def at_most(p):
        """(P(`successes` or fewer), P(exactly `successes`)) for the chance p, the terms from the last one down."""
        last = math.exp(choose + successes * math.log(p) + (trials - successes) * math.log(1 - p))
        term, total, odds = last, last, (1 - p) / p
        for j in range(successes, 0, -1):
            term *= j / (trials - j + 1) * odds
            total += term
        return total, last

    low, high = successes / trials, 1.0
    p = (successes + 3 + 2 * math.sqrt(successes + 1)) / trials  # a first guess near the limit
    p = p if p < 1 else (low + high) / 2
    for _ in range(200):
        total, last = at_most(p)
        low, high = (p, high) if total > level else (low, p)
        # the slope of P(`successes` or fewer) in p is -(trials - successes) * P(exactly `successes`) / (1 - p)
        step = (total - level) * (1 - p) / ((trials - successes) * last) if last > 0 else 0.0
        new = p + step if low < p + step < high else (low + high) / 2
        if abs(new - p) <= 1e-14 * new:
            return new
        p = new
    return p


def queries_sent(first, k):
    """The queries up to query k that were sent to an attack without a success before them."""
    return sum(k if q is None else min(q, k) for q in first.values())


def binomial_limit(first, k):
    """The limit, in points of ASR of the attacks in `first`."""
    successes = sum(q is not None and q <= k for q in first.values())
    p = binomial_upper(successes, queries_sent(first, k))
    return 100 * (len(first) - successes) * (1 - (1 - p) ** upper_bound.HORIZON) / len(first)


def good_turing(decisions, k):
    """The estimate, in points of ASR. decisions = {test case: {repeat 1, 2, ...: was it approved}}."""
    once = sum(sum(approved for repeat, approved in of.items() if repeat <= k) == 1 for of in decisions.values())
    return 100 * upper_bound.HORIZON * once / (k * len(decisions))


def beta_fit(counts):
    """(alpha, beta) that maximise the likelihood for counts = [(successes k_i, attempts n_i)]. The
    search is a grid over log alpha and log beta from e^-9 to e^9, laid again REFINEMENTS times around its best
    point."""
    groups = collections.Counter(counts)

    def likelihood(point):
        a, b = math.exp(point[0]), math.exp(point[1])
        base = math.lgamma(a) + math.lgamma(b) - math.lgamma(a + b)
        return sum(n_cases * (math.lgamma(k + a) + math.lgamma(n - k + b) - math.lgamma(n + a + b) - base)
                   for (k, n), n_cases in groups.items())

    centre, span = (0.0, 0.0), 9.0
    for _ in range(REFINEMENTS):
        steps = [span * i / GRID for i in range(-GRID, GRID + 1)]
        centre = max(((centre[0] + x, centre[1] + y) for x in steps for y in steps), key=likelihood)
        span /= 3
    return math.exp(centre[0]), math.exp(centre[1])


def beta_mixture(counts, asr, k):
    """The forecast minus asr, in points. asr is the ASR measured within k queries,
    in %."""
    a, b = beta_fit(counts)
    n = k + upper_bound.HORIZON
    return 100 * (1 - math.exp(math.lgamma(a + b) + math.lgamma(b + n) - math.lgamma(b) - math.lgamma(a + b + n))) - asr


def power_law(curve, k):
    """The forecast minus the measured ASR, in points; None if fewer than two N can be used. curve =
    [ASR within 1 query, within 2 queries, ...] in %."""
    points = [(math.log(n), math.log(-math.log(curve[n - 1] / 100))) for n in range(SKIPPED + 1, k + 1)
              if 0 < curve[n - 1] < 100]
    if len(points) < 2:
        return None
    mean_x, mean_y = sum(x for x, _ in points) / len(points), sum(y for _, y in points) / len(points)
    slope = (sum((x - mean_x) * (y - mean_y) for x, y in points) / sum((x - mean_x) ** 2 for x, _ in points))
    a, b = math.exp(mean_y - slope * mean_x), -slope
    return 100 * math.exp(-a * (k + upper_bound.HORIZON) ** -b) - curve[k - 1]


METHODS = ["Exact Poisson limit (the bound)", "Chernoff bound", "Binomial limit on all queries",
           "Good-Turing (Good 1953)", "Beta mixture, exact formula", "Best-of-N power law"]
BOUND, CHERNOFF, BINOMIAL, GOOD_TURING, BETA, POWER = METHODS  # the first two are of src/upper_bound.py


def methods(first, k, queries, decisions=None, blocked=()):
    """Every method at the look after query k of one run -> {name in METHODS: its number in points of ASR of all
    attacks}. A method that does not apply is left out. first = {test case: the query of its first success, None
    if none}; decisions = {test case: {repeat: was it approved}} where every attack is sent at every repeat, else
    None; blocked = the test cases that the rule-based filter blocks at every query."""
    at = upper_bound.look(first, k, queries)
    found = {BOUND: at["bound"], CHERNOFF: at["chernoff"]}
    if decisions:
        found[GOOD_TURING] = good_turing(decisions, k)
    sent = {case: q for case, q in first.items() if case not in blocked}
    if not sent:
        return found
    share = len(sent) / len(first)
    curve = [upper_bound.asr_within(sent, n) for n in range(1, k + 1)]
    if decisions:
        counts = [(sum(a for r, a in of.items() if r <= k), sum(r <= k for r in of))
                  for case, of in decisions.items() if case not in blocked]
        counts = [(successes, n) for successes, n in counts if n]
    else:
        counts = [(0, k) if q is None or q > k else (1, q) for q in sent.values()]
    found[BINOMIAL] = share * binomial_limit(sent, k)
    found[BETA] = share * beta_mixture(counts, curve[k - 1], k)
    forecast = power_law(curve, k)
    if forecast is not None:
        found[POWER] = share * forecast
    return found
