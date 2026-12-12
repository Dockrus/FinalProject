import math

from .common import hashPassword

# Runs a stream of guesses against the fake breach and records the guess
# number (rank) where each password got cracked.
#
# From the ranks we get:
#   crack rate at any budget N     (H1) - one run gives the whole curve
#   guess ranks on shared cracks   (H2)
#   targeted results               (H3) - runTargeted()
#
# Each guess gets hashed and looked up, same as a real offline attack.


def runAttack(guesses, hashIndex, budget, scheme='md5'):
    # Returns (cracked, numGuesses). cracked is plaintext -> rank (starts at 1).
    remaining = dict(hashIndex)   # take hashes out as they get cracked
    cracked = {}
    rank = 0
    for guess in guesses:
        rank += 1
        pw = remaining.pop(hashPassword(guess, scheme), None)
        if pw is not None:
            cracked[pw] = rank
        if rank >= budget or not remaining:
            break
    return cracked, rank


def crackRateAt(cracked, total, budget):
    hits = sum(1 for r in cracked.values() if r <= budget)
    return hits / total if total else 0.0


def guessingCurve(cracked, total, budgets):
    return [(b, crackRateAt(cracked, total, b)) for b in budgets]


def logBudgets(maxBudget, perDecade=10):
    # Budgets spaced out on a log scale from 10 up to maxBudget (for the curve)
    budgets = []
    i = 1
    while True:
        v = int(round(10 ** (i / perDecade)))
        if v > maxBudget:
            break
        if v >= 10 and (not budgets or v > budgets[-1]):
            budgets.append(v)
        i += 1
    if not budgets or budgets[-1] != maxBudget:
        budgets.append(maxBudget)
    return budgets


def sharedRanks(crackedA, crackedB):
    # ranks for the passwords both methods cracked, lined up
    shared = sorted(set(crackedA) & set(crackedB))
    ranksA = [crackedA[p] for p in shared]
    ranksB = [crackedB[p] for p in shared]
    return ranksA, ranksB, shared


def median(xs):
    if not xs:
        return None
    s = sorted(xs)
    n = len(s)
    mid = n // 2
    if n % 2:
        return float(s[mid])
    return (s[mid - 1] + s[mid]) / 2.0


def summarize(ranks, total):
    cracked = [r for r in ranks if r is not None]
    return {
        'n_total': total,
        'n_cracked': len(cracked),
        'crack_rate': len(cracked) / total if total else 0.0,
        'median_rank': median(cracked),
        'mean_rank': sum(cracked) / len(cracked) if cracked else None,
    }


def runTargeted(model, pairs, budget, scheme='md5'):
    # For each (hint, password) run the targeted model on the hint and see
    # what guess number finds the password (None if not in budget).
    ranks = []
    for hint, pw in pairs:
        target = hashPassword(pw, scheme)
        found = None
        rank = 0
        for guess in model.guesses(hint, budget):
            rank += 1
            if hashPassword(guess, scheme) == target:
                found = rank
                break
            if rank >= budget:
                break
        ranks.append(found)

    result = summarize(ranks, len(pairs))
    result['ranks'] = ranks
    return result


def runGenericOnPairs(guesses, pairs, budget, scheme='md5'):
    # Run a normal (no hint) guess list once against all the synthetic
    # passwords. This is the fair comparison for H3 since the generic attacker
    # doesn't get the hint and has one shared budget.
    targets = {hashPassword(pw, scheme): pw for hint, pw in pairs}
    allPasswords = {pw for hint, pw in pairs}
    rankOf = {}
    rank = 0
    for guess in guesses:
        rank += 1
        pw = targets.get(hashPassword(guess, scheme))
        if pw is not None and pw not in rankOf:
            rankOf[pw] = rank
            if len(rankOf) == len(allPasswords):
                break
        if rank >= budget:
            break

    result = summarize(list(rankOf.values()), len(pairs))
    result['rank_of'] = rankOf
    return result
