import numpy as np

# Stats for the results section.
# bootstrapCI  - 95% confidence interval on a crack rate (H1)
# wilcoxonTest - paired test on guess ranks (H2)


def bootstrapCI(cracked, numBoot=2000, alpha=0.05, seed=1331):
    # cracked is a list of 0/1, one per test password (1 = cracked in budget).
    # Returns (crack rate, low, high).
    arr = np.asarray(cracked, dtype=np.float64)
    if arr.size == 0:
        return 0.0, 0.0, 0.0

    rng = np.random.default_rng(seed)
    point = float(arr.mean())
    idx = rng.integers(0, arr.size, size=(numBoot, arr.size))
    boots = arr[idx].mean(axis=1)
    low = float(np.percentile(boots, 100 * alpha / 2))
    high = float(np.percentile(boots, 100 * (1 - alpha / 2)))
    return point, low, high


def wilcoxonTest(ranksA, ranksB):
    # Returns (statistic, p value, median of a - b).
    # A negative median difference means A got there in fewer guesses.
    a = np.asarray(ranksA, dtype=np.float64)
    b = np.asarray(ranksB, dtype=np.float64)
    if a.size < 10 or a.size != b.size:
        return None, None, None

    diff = a - b
    medianDiff = float(np.median(diff))
    if np.all(diff == 0):
        return 0.0, 1.0, medianDiff

    try:
        from scipy.stats import wilcoxon
        stat, p = wilcoxon(a, b, zero_method='wilcox', alternative='two-sided')
        return float(stat), float(p), medianDiff
    except Exception:
        return None, None, medianDiff
