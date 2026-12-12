import hashlib
import math
import os
import time

import numpy as np

from .common import parseStructure

# Used by the website. Answers "at what guess would each attack get this
# password?" for one password, without running a whole attack every time.
#
# Baseline: the whole guess list is only 100k words x 115 rules, so we make
# it once, save a short hash of every unique guess with its rank, and then a
# lookup is just a binary search. This gives the exact rank.
#
# PCFG: the PCFG never runs out of guesses, so we make the first N guesses
# the same way (exact rank). Past N we estimate the rank with the Monte Carlo
# method from Dell'Amico and Filippone (CCS 2015): sample a lot of passwords
# from the model, and count how many of them the model thinks are more likely
# than ours (weighted by 1 / sample probability).

# guesses per second for the time estimates. GPU numbers are hashcat
# benchmarks for one RTX 4090 (Chick3nman's benchmark gist).
HASH_RATES = [
    ('One RTX 4090, MD5 (unsalted, like our experiment)', 164.1e9),
    ('One RTX 4090, SHA-1', 50.6e9),
    ('One RTX 4090, bcrypt cost 5 (a slow hash)', 184e3),
]


def shortHash(guess):
    # 8 byte hash of a guess so 11 million guesses fit in a numpy array
    data = guess.encode('utf-8', errors='surrogatepass')
    return int.from_bytes(hashlib.blake2b(data, digest_size=8).digest(), 'little')


def structToString(struct):
    return ''.join(f'{c}{n}' for c, n in struct)


class RankTable:
    # Sorted short hashes and the rank of each one. extra holds other columns
    # (like which rule made the guess) in the same order.

    def __init__(self, keys, ranks, extra=None):
        self.keys = keys
        self.ranks = ranks
        self.extra = extra or {}

    def lookup(self, guess):
        # returns the index into the table or None
        k = np.uint64(shortHash(guess))
        i = int(np.searchsorted(self.keys, k))
        if i < len(self.keys) and self.keys[i] == k:
            return i
        return None

    def rankOf(self, guess):
        i = self.lookup(guess)
        if i is None:
            return None
        return int(self.ranks[i])

    def ranksOfMany(self, guesses):
        # same as rankOf for a whole list, 0 means not in the table
        k = np.fromiter((shortHash(g) for g in guesses), dtype=np.uint64)
        i = np.searchsorted(self.keys, k)
        i = np.minimum(i, len(self.keys) - 1)
        found = self.keys[i] == k
        return np.where(found, self.ranks[i], 0)

    def size(self):
        return len(self.keys)

    def save(self, path):
        np.savez(path, keys=self.keys, ranks=self.ranks, **self.extra)

    @staticmethod
    def load(path):
        data = np.load(path)
        extra = {k: data[k] for k in data.files if k not in ('keys', 'ranks')}
        return RankTable(data['keys'], data['ranks'], extra)


def fromOrderedKeys(allKeys, valid=None):
    # allKeys is in guess order and can have repeats. Keep the first time each
    # guess shows up (that's what the attack does) and number them 1, 2, 3...
    if valid is not None:
        positions = np.nonzero(valid)[0]
        allKeys = allKeys[valid]
    else:
        positions = np.arange(len(allKeys))
    keys, firstIdx = np.unique(allKeys, return_index=True)
    order = np.argsort(firstIdx, kind='stable')
    ranks = np.empty(len(keys), dtype=np.int64)
    ranks[order] = np.arange(1, len(keys) + 1)
    return keys, ranks, positions[firstIdx]


def buildBaselineTable(guesser):
    # every rule on every word, same order as BaselineGuesser.guesses()
    numWords = len(guesser.dictionary)
    chunks = []
    validChunks = []
    for name, rule in guesser.rules:
        row = []
        ok = []
        for word in guesser.dictionary:
            g = rule(word)
            row.append(shortHash(g) if g else 0)
            ok.append(bool(g))
        chunks.append(np.array(row, dtype=np.uint64))
        validChunks.append(np.array(ok, dtype=bool))
    allKeys = np.concatenate(chunks)
    valid = np.concatenate(validChunks)
    keys, ranks, pos = fromOrderedKeys(allKeys, valid)
    extra = {
        'rule': (pos // numWords).astype(np.int16),
        'word': (pos % numWords).astype(np.int32),
    }
    return RankTable(keys, ranks, extra)


def buildPcfgTable(pcfg, budget):
    # first budget PCFG guesses. They never repeat so rank = position.
    keys = np.fromiter((shortHash(g) for g in pcfg.guesses(budget)), dtype=np.uint64)
    keys, ranks, pos = fromOrderedKeys(keys)
    return RankTable(keys, ranks)


def loadOrBuild(path, builder):
    # build once, then load from the cache folder the next time
    if os.path.exists(path):
        return RankTable.load(path)
    table = builder()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    table.save(path)
    return table


class PcfgScorer:
    # Probability of one password under the PCFG and the Monte Carlo rank
    # estimate for passwords past the exact table.

    def __init__(self, pcfg, numSamples=50000, seed=1331):
        self.pcfg = pcfg
        # piece -> (log prob, position in its list) for each segment type
        self.pieceInfo = {}
        for seg, (pieces, logps) in pcfg.terminals.items():
            self.pieceInfo[seg] = {p: (lp, i) for i, (p, lp) in enumerate(zip(pieces, logps))}
        # structure -> 1 for the most common one, 2 for the next...
        items = sorted(pcfg.structLogP.items(), key=lambda kv: -kv[1])
        self.structOrder = {s: i + 1 for i, (s, lp) in enumerate(items)}
        self.buildSamples(numSamples, seed)

    def score(self, pw):
        # Returns a dict with the log prob (None if the PCFG can't make it)
        # and how the PCFG would build it.
        struct, pieces = parseStructure(pw)
        out = {'structure': structToString(struct), 'logp': None, 'parts': [], 'reason': None}
        if struct not in self.pcfg.structLogP:
            out['reason'] = f'structure {out["structure"]} is not one of the {len(self.pcfg.structLogP):,} structures it learned'
            return out

        logp = self.pcfg.structLogP[struct]
        out['structureP'] = math.exp(logp)
        out['structureRank'] = self.structOrder.get(struct)
        missing = []
        for seg, piece in zip(struct, pieces):
            info = self.pieceInfo.get(seg, {}).get(piece)
            name = f'{seg[0]}{seg[1]}'
            if info is None:
                missing.append(f'"{piece}" ({name})')
                out['parts'].append({'piece': piece, 'type': name, 'p': None, 'rank': None})
                continue
            lp, i = info
            logp += lp
            out['parts'].append({'piece': piece, 'type': name, 'p': math.exp(lp), 'rank': i + 1})
        if missing:
            out['reason'] = 'never saw ' + ', '.join(missing) + ' in training'
            return out
        out['logp'] = logp
        return out

    def buildSamples(self, n, seed):
        # Sample n passwords from the (cut down) grammar. We sample from the
        # normalized version (q) so the estimate is
        #   rank(pw) ~ sum over samples more likely than pw of 1 / (n * q)
        rng = np.random.default_rng(seed)
        structs = [s for s in self.pcfg.structLogP if self.pcfg.canUse(s)]
        sLogP = np.array([self.pcfg.structLogP[s] for s in structs])
        sQ = np.exp(sLogP - sLogP.max())
        sQ /= sQ.sum()

        segQ = {}
        for seg, (pieces, logps) in self.pcfg.terminals.items():
            lp = np.array(logps)
            q = np.exp(lp - lp.max())
            segQ[seg] = (lp, q / q.sum())

        picks = rng.choice(len(structs), size=n, p=sQ)
        logP = sLogP[picks].copy()
        logQ = np.log(sQ[picks])
        for sid in np.unique(picks):
            rows = np.nonzero(picks == sid)[0]
            for seg in structs[sid]:
                lp, q = segQ[seg]
                idx = rng.choice(len(q), size=len(rows), p=q)
                logP[rows] += lp[idx]
                logQ[rows] += np.log(q[idx])

        # sort most likely first and keep a running sum of 1 / (n q)
        order = np.argsort(-logP)
        self.sampleLogP = logP[order]
        self.cumWeight = np.cumsum(np.exp(-logQ[order]) / n)

    def estimateRank(self, logp):
        # how many guesses the PCFG makes before reaching this probability
        k = int(np.searchsorted(-self.sampleLogP, -logp, side='left'))
        if k == 0:
            return 1.0
        return float(self.cumWeight[k - 1]) + 1


def bruteForce(pw):
    # what a plain brute force over the character sets used would need
    sets = 0
    if any(c.islower() for c in pw):
        sets += 26
    if any(c.isupper() for c in pw):
        sets += 26
    if any(c.isdigit() for c in pw):
        sets += 10
    if any(not c.isalnum() for c in pw):
        sets += 33
    sets = max(sets, 1)
    bits = len(pw) * math.log2(sets)
    return {'charset': sets, 'bits': bits, 'guesses': 2 ** bits}


def describe(pw):
    struct, pieces = parseStructure(pw)
    return {
        'length': len(pw),
        'lower': sum(c.islower() for c in pw),
        'upper': sum(c.isupper() for c in pw),
        'digits': sum(c.isdigit() for c in pw),
        'symbols': sum(not c.isalnum() for c in pw),
        'structure': structToString(struct),
        'pieces': pieces,
    }


def timeToCrack(guesses, localRate=None):
    # localRate adds a row for this computer running plain Python
    rates = list(HASH_RATES)
    if localRate:
        rates.insert(0, ('This computer, plain Python MD5 (our code)', localRate))
    out = []
    for name, rate in rates:
        out.append({'setup': name, 'rate': rate, 'seconds': guesses / rate})
    return out


def measureRate(n=200000):
    # how fast this computer does MD5 in plain Python (for the demo)
    start = time.time()
    for i in range(n):
        hashlib.md5(str(i).encode()).hexdigest()
    return n / max(time.time() - start, 1e-6)
