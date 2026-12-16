"""Small, dependency-free statistics used by the analysis (tested in tests/)."""
import math


def wilson(k, n, z=1.96):
    """95% Wilson score interval for k successes out of n, as percentages."""
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (100 * (centre - half), 100 * (centre + half))


def fisher_less(a, b, c, d):
    """One-sided Fisher exact p-value that group 1 (a of a+b) has FEWER events than group 2 (c of c+d)."""
    n, r1, c1 = a + b + c + d, a + b, a + c
    def pmf(x):
        return math.comb(r1, x) * math.comb(n - r1, c1 - x) / math.comb(n, c1)
    return sum(pmf(x) for x in range(max(0, c1 - (n - r1)), a + 1))


def cmh(tables):
    """Cochran-Mantel-Haenszel test over 2x2 strata [(a, b, c, d), ...].

    a = exposed with event, b = exposed without, c = unexposed with, d = unexposed without.
    Returns (chi2 with continuity correction, two-sided p, Mantel-Haenszel common odds ratio).
    """
    num = var = or_num = or_den = 0.0
    for a, b, c, d in tables:
        n = a + b + c + d
        if n < 2:
            continue
        num += a - (a + b) * (a + c) / n
        var += (a + b) * (c + d) * (a + c) * (b + d) / (n * n * (n - 1))
        or_num += a * d / n
        or_den += b * c / n
    chi2 = (abs(num) - 0.5) ** 2 / var if var else float("nan")
    p = math.erfc(math.sqrt(chi2 / 2)) if var else float("nan")
    odds = or_num / or_den if or_den else float("inf")
    return chi2, p, odds
