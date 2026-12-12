import heapq
import math
from collections import Counter, defaultdict

from .common import parseStructure

# Learned model for the untargeted attack: a PCFG (probabilistic context-free
# grammar), based on Weir et al. 2009.
#
# From the training passwords it learns:
#   P(structure)  - how likely each pattern is, like L8 D1 S1
#   P(piece)      - for each segment type (like L8 or D1), which strings fill it
#
# P(guess) = P(structure) * P(piece 1) * P(piece 2) * ...
#
# Guesses come out from most likely to least likely using a heap and Weir's
# "pivot" trick, so every guess is made once and its position is its rank.
# A string can only have one structure so there are no duplicates.


class PCFG:

    def __init__(self, terminalCap=50000, structureCap=5000, minCount=1):
        self.terminalCap = terminalCap      # keep top N pieces per segment type
        self.structureCap = structureCap    # keep top N structures
        self.minCount = minCount
        self.structLogP = {}
        # segment type -> (pieces, log probs), most likely first
        self.terminals = {}
        self.numTrained = 0

    def train(self, passwords):
        structCounts = Counter()
        pieceCounts = defaultdict(Counter)
        n = 0
        for pw in passwords:
            struct, pieces = parseStructure(pw)
            if not struct:
                continue
            structCounts[struct] += 1
            for seg, piece in zip(struct, pieces):
                pieceCounts[seg][piece] += 1
            n += 1
        self.numTrained = n

        # structure probabilities (log so they don't underflow)
        total = float(sum(structCounts.values()))
        self.structLogP = {}
        for s, c in structCounts.most_common(self.structureCap):
            if c >= self.minCount:
                self.structLogP[s] = math.log(c / total)

        # piece probabilities for each segment type
        for seg, counter in pieceCounts.items():
            segTotal = float(sum(counter.values()))
            top = counter.most_common(self.terminalCap)
            pieces = [p for p, c in top]
            logps = [math.log(c / segTotal) for p, c in top]
            self.terminals[seg] = (pieces, logps)
        return self

    def canUse(self, struct):
        # skip structures where some segment has no pieces
        for seg in struct:
            if seg not in self.terminals or not self.terminals[seg][0]:
                return False
        return True

    def guesses(self, budget):
        # Heap entries are (-logprob, structure id, piece indexes, pivot).
        # heapq pops the smallest, so -logprob gives the most likely guess first.
        structs = [s for s in self.structLogP if self.canUse(s)]
        if not structs:
            return

        segLists = []
        for s in structs:
            segLists.append([self.terminals[seg] for seg in s])

        # start each structure with its most likely piece in every slot
        heap = []
        for sid, s in enumerate(structs):
            logp = self.structLogP[s] + sum(segLists[sid][j][1][0] for j in range(len(s)))
            idx = tuple(0 for _ in s)
            heapq.heappush(heap, (-logp, sid, idx, 0))

        count = 0
        while heap and count < budget:
            negLogP, sid, idx, pivot = heapq.heappop(heap)
            segs = segLists[sid]
            guess = ''.join(segs[j][0][idx[j]] for j in range(len(idx)))
            yield guess
            count += 1
            if count >= budget:
                return

            # Pivot rule: only bump slots at or after the pivot. This way each
            # combination only gets pushed once.
            structLP = self.structLogP[structs[sid]]
            for j in range(pivot, len(idx)):
                nextI = idx[j] + 1
                if nextI < len(segs[j][1]):
                    newIdx = idx[:j] + (nextI,) + idx[j + 1:]
                    logp = structLP + sum(segs[k][1][newIdx[k]] for k in range(len(newIdx)))
                    heapq.heappush(heap, (-logp, sid, newIdx, j))

    def topStructures(self, k=10):
        items = sorted(self.structLogP.items(), key=lambda kv: -kv[1])[:k]
        return [(s, math.exp(lp)) for s, lp in items]

    def numStructures(self):
        return len(self.structLogP)

    def numTerminalTypes(self):
        return len(self.terminals)
