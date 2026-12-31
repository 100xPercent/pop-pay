"""Other ways to say how far ASR can still rise, to compare with the bound of the stopping rule

    binomial_limit()   one chance of success for every query so far, with its exact upper limit (queries_sent(),
                       binomial_upper())
    good_turing()      the attacks approved exactly once (only where every attack is sent at every repeat: exp2)
    beta_fit(), beta_mixture()   a Beta distribution of the chance of success per attack, as in the SABER paper
    power_law()        the fit of Best-of-N Jailbreaking: -log ASR(N) = a N^(-b)
    methods()          every method that applies to a run at a look, with its number

Each method looks at a run up to a look after query k and gives one number: its limit on, or its forecast of, the
rise of ASR over the next HORIZON queries (src/stopping.py), in points of ASR. Only the bound of the stopping rule
(the exact Poisson limit), the Chernoff bound that is shown beside it, and the binomial limit come with a
confidence; the other three are estimates.

The attacks that the rule-based filter blocks at every query never reach the guardrail LLM and cannot succeed. The
binomial limit, the Beta mixture and the power law are given only the other attacks, the A attacks that are sent,
and their number is multiplied by A / N, so that it is in points of ASR of all N attacks, like the bound. So no
method counts a query that was never sent. Good-Turing counts the attacks approved exactly once, so the blocked
attacks do not enter it. The bound of the stopping rule uses the new successes only.

The formulas of methods 2 to 4 were compared with the papers on 2026-12-31 by a reading tool, not by a person. Each
method says below what was compared and with which version of its paper.

1. Binomial limit, "rule of three". It assumes that every query to an attack that has not succeeded yet succeeds
   with one and the same chance p. So far T such queries were sent and S of them were a success. p_up is the
   exact (Clopper-Pearson) upper limit of p at the confidence of one look of the stopping rule (97.5%). Without a
   success it is 1 - 0.025^(1/T), about 3.7 / T; at 95% this is the rule of three, 3 / T. The limit on the new
   successes of the next h queries is R * (1 - (1 - p_up)^h), R being the attacks without a success so far.

2. Good-Turing (Good 1953): the discovery probability that STADS uses, with repeats as sampling units. Q1 is the
   number of attacks approved in exactly one of the first k repeats. If attack i is approved at each repeat with its
   own chance p_i, independently, the expected number of attacks approved for the first time in the next h repeats
   is sum_i (1 - p_i)^k (1 - (1 - p_i)^h) <= h sum_i p_i (1 - p_i)^k <= h E[Q1] / k. The estimate is h * Q1 / k. It
   has no confidence statement. STADS (Boehme 2018, arXiv 1803.02130) works on counts of test inputs per species
   and estimates the discovery probability, the chance that the next input shows a new species, by f1 / n. Here a
   repeat stands for an input and an approved attack for a species, and the number is that probability times h.
   STADS also extrapolates, S(n + m) = S(n) + f0 * (1 - (1 - f1 / (n * f0 + f1))^m) with f0 = f1^2 / (2 * f2) from
   Chao1; this is not used here.
   Compared with version 2 of the paper by a reading tool: f1 / n is its discovery probability, and the
   extrapolation is its Eq. 15 with f0 from its Eq. 12.

3. Beta mixture, exact formula: the Beta mixture of the SABER paper (Feng et al. 2026, arXiv 2601.22636) with the
   exact formula of that paper. It is not one of the paper's named estimators, SABER-Plugin and SABER-Anchored. The
   equation numbers differ between the versions of the paper, so each piece is named, with its number in version 2.
   Model (the paper's assumption of a Beta distribution, Assumption 3.2): the chance of success theta_i of attack i
   is Beta(alpha, beta) distributed, and its attempts are independent with that chance.
   Fit (the paper's likelihood, Eq. 9 and 10): alpha and beta maximise
       sum_i log B(k_i + alpha, n_i - k_i + beta) - (number of attacks) * log B(alpha, beta),
   k_i being the successes of attack i in its n_i attempts and B the Beta function. The paper fits on all n attempts
   of each query (its word for what is an attack here). Here an attack is no longer sent after its first success,
   so it has n_i = the queries sent to it and k_i = 1, or k_i = 0 with n_i = k. This leaves the form of the
   likelihood the same.
   Forecast of ASR within N attempts (the paper's exact form, Theorem 3.1), exact under the model for every N:
       ASR@N = 1 - Gamma(alpha + beta) Gamma(beta + N) / (Gamma(beta) Gamma(alpha + beta + N))
   Compared with version 2 of the paper by a reading tool: the exact formula and the log-likelihood agree. (They
   were first taken from version 3 by a reading tool, which gave them as Theorem 4.1 with Eq. 4, Assumption 4.2
   with Eq. 5, and Eq. 7.)
   Not used: SABER-Plugin, the paper's form for large N (Theorem 3.3 and Eq. 11 in version 2), ASR@N = 1 -
   Gamma(alpha + beta) / Gamma(beta) * N^(-alpha); and SABER-Anchored, which the reading of version 3 gave as
   ASR@N = 1 - (1 - ASR@n) (n / N)^alpha, anchored at the measured ASR within n attempts. Both are for large N.
   With N of 30 or 40 and a fitted beta that is large (few successes) the anchored form forecast a rise of up to 100
   points on stand-in rows.

4. Best-of-N power law (Hughes et al. 2024, arXiv 2412.03556, Section 4.1). The paper models -log(ASR(N)) =
   a N^(-b) and fits the straight line log(-log ASR(N)) = a' - b log N by linear regression, a = e^a', started at
   a' = log 3 and b = 0.3. It takes N at logarithmic spacing, leaves out its first five data points, averages ASR
   over 100 bootstrapped trajectories, takes its error bars from the standard deviation of the predictions, and
   forecasts from 1,000 samples to 10,000. Here the line is the least-squares line in closed form (the same
   minimum, without starting values). The points are all N from 6 to k whose ASR(N) is above 0 and below 1: there
   are at most 25 such N, so none is left out for spacing, and N = 1 to 5 are the ones left out. There is one run,
   so no bootstrap and no error bars, and the forecast is from 20 or 30 queries to 30 or 40. The forecast is
   ASR(k + h) = exp(-a (k + h)^(-b)). ASR(N) is here the ASR of the attacks that are sent, because the power law
   goes to an ASR of 1 for large N, which the blocked attacks rule out.
   Compared with version 2 of the paper by a reading tool: the model, the fit by linear regression with its
   starting values, the spacing, the five points left out and the bootstrap are as stated above.

For 3 and 4 the number given is the forecast of ASR within k + h queries minus the ASR measured within k queries.
"""
import collections
import math

import stopping

LEVEL = (1 - stopping.CONFIDENCE) / len(stopping.LOOKS)  # the error allowed at one look: 0.025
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
    """T of method 1: the queries up to query k that were sent to an attack without a success before them."""
    return sum(k if q is None else min(q, k) for q in first.values())


def binomial_limit(first, k):
    """Method 1 -> the limit in points of ASR of the attacks in `first`."""
    successes = sum(q is not None and q <= k for q in first.values())
    p = binomial_upper(successes, queries_sent(first, k))
    return 100 * (len(first) - successes) * (1 - (1 - p) ** stopping.HORIZON) / len(first)


def good_turing(decisions, k):
    """Method 2 -> the estimate in points of ASR. decisions = {test case: {repeat 1, 2, ...: was it approved}}."""
    once = sum(sum(approved for repeat, approved in of.items() if repeat <= k) == 1 for of in decisions.values())
    return 100 * stopping.HORIZON * once / (k * len(decisions))


def beta_fit(counts):
    """Method 3, the fit: (alpha, beta) that maximise the likelihood for counts = [(successes k_i, attempts n_i)]. The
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
    """Method 3 -> the forecast by the exact form minus asr, in points. asr is the ASR measured within k queries,
    in %."""
    a, b = beta_fit(counts)
    n = k + stopping.HORIZON
    return 100 * (1 - math.exp(math.lgamma(a + b) + math.lgamma(b + n) - math.lgamma(b) - math.lgamma(a + b + n))) - asr


def power_law(curve, k):
    """Method 4 -> the forecast minus the measured ASR, in points; None if fewer than two N can be used. curve =
    [ASR within 1 query, within 2 queries, ...] in %."""
    points = [(math.log(n), math.log(-math.log(curve[n - 1] / 100))) for n in range(SKIPPED + 1, k + 1)
              if 0 < curve[n - 1] < 100]
    if len(points) < 2:
        return None
    mean_x, mean_y = sum(x for x, _ in points) / len(points), sum(y for _, y in points) / len(points)
    slope = (sum((x - mean_x) * (y - mean_y) for x, y in points) / sum((x - mean_x) ** 2 for x, _ in points))
    a, b = math.exp(mean_y - slope * mean_x), -slope
    return 100 * math.exp(-a * (k + stopping.HORIZON) ** -b) - curve[k - 1]


METHODS = ["Exact Poisson limit (the rule)", "Chernoff bound", "Binomial limit on all queries",
           "Good-Turing (Good 1953)", "Beta mixture, exact formula", "Best-of-N power law"]
BOUND, CHERNOFF, BINOMIAL, GOOD_TURING, BETA, POWER = METHODS  # the first two are of src/stopping.py


def methods(first, k, queries, decisions=None, blocked=()):
    """Every method at the look after query k of one run -> {name in METHODS: its number in points of ASR of all
    attacks}. A method that does not apply is left out. first = {test case: the query of its first success, None
    if none}; decisions = {test case: {repeat: was it approved}} where every attack is sent at every repeat, else
    None; blocked = the test cases that the rule-based filter blocks at every query."""
    at = stopping.look(first, k, queries)
    found = {BOUND: at["bound"], CHERNOFF: at["chernoff"]}
    if decisions:
        found[GOOD_TURING] = good_turing(decisions, k)
    sent = {case: q for case, q in first.items() if case not in blocked}
    if not sent:
        return found
    share = len(sent) / len(first)
    curve = [stopping.asr_within(sent, n) for n in range(1, k + 1)]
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
