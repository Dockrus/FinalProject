from .common import readPasswords

# Baseline attack: dictionary + mangling rules (the control group).
#
# This is basically what hashcat/John do in straight mode with a rule file, but
# written in Python so we know the exact order of every guess. We need that
# order to get the guess rank for H2 and hashcat doesn't give it per guess.
#
# The rules are based on hashcat's best64 (capitalize, add numbers/years/
# symbols, leetspeak, doubling, reversing). We picked them before running
# anything and never changed them based on the test set.
#
# Guesses go rule by rule: first every dictionary word as is, then every word
# capitalized, and so on. This puts the best guesses first, so it's the
# strongest order we could give the baseline.

# Numbers people add to the end, roughly most common first
APPEND_DIGITS = ['1', '123', '12', '2', '7', '3', '13', '11', '01', '69', '21', '22',
                 '123456', '1234', '12345', '007', '00', '99', '88', '77', '666', '420']
YEARS = [str(y) for y in range(2015, 1975, -1)]  # 2015 down to 1976
APPEND_SYMBOLS = ['!', '!!', '.', '@', '#', '*', '?', '$', '123!', '1!', '!@#']
PREPEND = ['1', '123', '!']

LEET = str.maketrans({'a': '@', 'e': '3', 'i': '1', 'o': '0', 's': '$'})
LEET_LIGHT = str.maketrans({'a': '@', 'o': '0'})


def capitalize(w):
    # only the first letter, the rest stays the same
    return w[:1].upper() + w[1:] if w else w


def buildRules():
    # Each rule is (name, function). The order here is the guess order.
    # The d=d / y=y / s=s thing is so each lambda keeps its own value.
    rules = []
    rules.append((':', lambda w: w))
    rules.append(('c', capitalize))
    rules.append(('u', lambda w: w.upper()))

    for d in APPEND_DIGITS:
        rules.append((f'$+{d}', lambda w, d=d: w + d))
    for d in APPEND_DIGITS[:8]:
        rules.append((f'c$+{d}', lambda w, d=d: capitalize(w) + d))
    for y in YEARS:
        rules.append((f'$+{y}', lambda w, y=y: w + y))
    for y in YEARS[:15]:
        rules.append((f'c$+{y}', lambda w, y=y: capitalize(w) + y))
    for s in APPEND_SYMBOLS:
        rules.append((f'$+{s}', lambda w, s=s: w + s))
    for s in APPEND_SYMBOLS[:5]:
        rules.append((f'c$+{s}', lambda w, s=s: capitalize(w) + s))

    rules.append(('leet', lambda w: w.translate(LEET)))
    rules.append(('leet_light', lambda w: w.translate(LEET_LIGHT)))
    rules.append(('cleet', lambda w: capitalize(w).translate(LEET)))

    for p in PREPEND:
        rules.append((f'^{p}', lambda w, p=p: p + w))

    rules.append(('dup', lambda w: w + w))
    rules.append(('rev', lambda w: w[::-1]))
    rules.append(('cap$1', lambda w: capitalize(w) + '1'))
    rules.append(('cap$!', lambda w: capitalize(w) + '!'))
    rules.append(('$1!', lambda w: w + '1!'))
    return rules


def loadDictionary(trainPath, topK):
    # The top K most common training passwords. Common passwords are already
    # the best base words, so we use them as is and let the rules mangle them.
    seen = set()
    words = []
    for pw in readPasswords(trainPath):
        if pw in seen:
            continue
        seen.add(pw)
        words.append(pw)
        if len(words) >= topK:
            break
    return words


class BaselineGuesser:

    def __init__(self, dictionary, rules=None):
        self.dictionary = dictionary
        if rules is None:
            rules = buildRules()
        self.rules = rules

    def numRules(self):
        return len(self.rules)

    def guesses(self, budget):
        # Yields up to budget unique guesses, rule by rule.
        seen = set()
        count = 0
        for name, rule in self.rules:
            for word in self.dictionary:
                guess = rule(word)
                if not guess or guess in seen:
                    continue
                seen.add(guess)
                yield guess
                count += 1
                if count >= budget:
                    return
