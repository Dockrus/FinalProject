import random
from collections import Counter

# Targeted attack (H3): the attacker knows a hint for the user (a base word,
# a name, or an old password) and guesses variations of it.
#
# We learn "edit templates" from the training passwords by splitting each one
# into:   prefix + transform(base word) + suffix
# The base word is the first run of letters, transform is a case change, and
# the prefix/suffix are whatever is around it. We count how often each
# (transform, prefix, suffix) shows up. To attack, we plug the hint into the
# most common templates first.
#
# There's also a synthetic (hint -> password) set at the bottom so we can test
# this without using any real person's info.

LEET = str.maketrans({'a': '@', 'e': '3', 'i': '1', 'o': '0', 's': '$'})
LEET_LIGHT = str.maketrans({'a': '@', 'o': '0'})


def capitalize(w):
    return w[:1].upper() + w[1:] if w else w


TRANSFORMS = {
    'lower': lambda w: w.lower(),
    'title': lambda w: capitalize(w.lower()),
    'upper': lambda w: w.upper(),
    'asis': lambda w: w,
    'leet': lambda w: w.lower().translate(LEET),
    'title_leet': lambda w: capitalize(w.lower()).translate(LEET),
    'leet_light': lambda w: w.lower().translate(LEET_LIGHT),
}


def guessCase(letters):
    # what case is the base word in?
    if letters.islower():
        return 'lower'
    if letters.isupper() and len(letters) > 1:
        return 'upper'
    if letters[:1].isupper() and letters[1:].islower():
        return 'title'
    return 'asis'


def splitPassword(pw):
    # (non-letters at the start, first run of letters, everything after)
    # '!!summer2009' -> ('!!', 'summer', '2009')
    i = 0
    while i < len(pw) and not pw[i].isalpha():
        i += 1
    j = i
    while j < len(pw) and pw[j].isalpha():
        j += 1
    return pw[:i], pw[i:j], pw[j:]


class TargetedEditModel:

    def __init__(self, minBaseLen=3, templateCap=2000):
        self.minBaseLen = minBaseLen
        self.templateCap = templateCap
        # list of ((transform, prefix, suffix), probability)
        self.templates = []

    def train(self, passwords):
        counts = Counter()
        total = 0
        for pw in passwords:
            prefix, letters, suffix = splitPassword(pw)
            if len(letters) < self.minBaseLen:
                continue
            # Only case changes are learned here. Leet swaps letters for
            # symbols/numbers so they'd break the letters split anyway; we add
            # leet guesses at the end instead.
            counts[(guessCase(letters), prefix, suffix)] += 1
            total += 1

        if total == 0:
            return self
        top = counts.most_common(self.templateCap)
        self.templates = [(template, c / total) for template, c in top]
        return self

    def guesses(self, hint, budget):
        # Variations of the hint, most common template first. After all the
        # templates we also try a few leet versions.
        seen = set()
        count = 0
        base = hint.strip()
        if not base:
            return

        for (case, prefix, suffix), p in self.templates:
            core = TRANSFORMS.get(case, TRANSFORMS['asis'])(base)
            guess = prefix + core + suffix
            if guess and guess not in seen:
                seen.add(guess)
                yield guess
                count += 1
                if count >= budget:
                    return

        commonSuffixes = [s for (c, pre, s), p in self.templates[:40]]
        for name in ('leet', 'title_leet', 'leet_light'):
            core = TRANSFORMS[name](base)
            for suffix in [''] + commonSuffixes:
                guess = core + suffix
                if guess and guess not in seen:
                    seen.add(guess)
                    yield guess
                    count += 1
                    if count >= budget:
                        return

    def numTemplates(self):
        return len(self.templates)


# Synthetic (hint -> password) set for H3.
# These suffixes are only used to make the test set. They're different from
# what the model learns so it can't just undo the generator.
SYNTH_SUFFIXES = ['1', '123', '12', '2024', '2023', '2022', '01', '!', '7',
                  '11', '1!', '99', '22', '007', '!!', '88', '21']


def commonBaseWords(passwords, numWords=1500, minLen=4, maxLen=8):
    # Common all-lowercase words from the training list. These are our hints
    # (stand-ins for names/words a person might start from).
    words = []
    seen = set()
    for pw in passwords:
        if (pw.isalpha() and pw.isascii() and pw.islower()
                and minLen <= len(pw) <= maxLen and pw not in seen):
            seen.add(pw)
            words.append(pw)
            if len(words) >= numWords:
                break
    return words


def buildSyntheticSet(baseWords, seed=1331):
    # For each base word make a password the way a person might:
    # change the case (sometimes leet) and add something to the end.
    # Returns a list of (hint, password).
    rng = random.Random(seed)
    pairs = []
    for w in baseWords:
        r = rng.random()
        if r < 0.45:
            core = capitalize(w)
        elif r < 0.65:
            core = w
        elif r < 0.78:
            core = w.upper()
        elif r < 0.90:
            core = capitalize(w).translate(LEET_LIGHT)
        else:
            core = capitalize(w).translate(LEET)

        suffix = rng.choice(SYNTH_SUFFIXES)
        if rng.random() < 0.15:   # about 15% have nothing added
            suffix = ''
        pairs.append((w, core + suffix))
    return pairs
