# Final Project
## Group 8 - Evan & Danner
CS 331 Computer Security

Learned vs. rule-based password guessing. We test whether a model that learns how people turn a base word into a password cracks more hashes, and cracks them in fewer guesses, than a normal dictionary-plus-rules attack with the same guess budget.

Everything here uses public password lists that were already leaked (RockYou, phpBB, MySpace from SecLists). We never attack a real system or account. We hash the test passwords ourselves to fake a breach and only report crack rates and guess ranks. See section 8.

## 1. Problem Statement and Hypothesis
Real passwords are rarely random. People start from a word that means something to them and make small, predictable edits: capitalize the first letter, add a year or a `!`, swap `a` to `@` or `o` to `0`, repeat or reverse it.

A dictionary attack with mangling rules has these edits as a fixed, hand-written list. A learned approach figures out how often each edit happens from data and makes its own guesses in order of likelihood.

Research question: Given a leaked password hash and, in the targeted version, a known base word or hint for the user, which method recovers the plaintext in fewer guesses: hand-written rules, or a model trained on how people make passwords?

### Hypotheses
1. H1 (coverage). At a fixed guess budget N, the learned model cracks a higher percent of held-out passwords than the dictionary-plus-rules baseline.
2. H2 (efficiency). For passwords both methods crack, the learned model gets to them in fewer guesses (lower guess rank).
3. H3 (targeted gain). When we have a hint for the user (base word, name, or old password), a learned variation generator beats both the generic baseline and the generic learned model.

## 2. Threat Model
We model an offline attacker who already has a file of password hashes (for example from a database breach) and wants the plaintexts. They can't hit a live login page, so there's no rate limiting or lockout. The only limit is compute, which we treat as a guess budget (how many guesses get hashed and checked).

There are two cases:
1. Untargeted: the attacker knows nothing about the users and runs one generic guess list against the whole file (H1, H2).
2. Targeted: the attacker has a hint for the user and guesses variations of it (H3).

## 3. What the Code Does
Each attacker makes an ordered list of guesses. Each guess is hashed with MD5 and checked against the fake breach file. When a guess matches, that password is cracked and we save the guess number (its rank).

| Method | What it is | Role |
|---|---|---|
| Baseline | Top 100k RockYou passwords + 115 best64-style rules | Control |
| PCFG | Probabilistic context-free grammar trained on RockYou (Weir et al. 2009) | Learned, untargeted |
| Targeted edit model | Learns P(password \| base word) from RockYou, then uses it on a hint | Learned, targeted (H3) |

Everything is trained only on RockYou (2009). Testing is on phpBB (main) and MySpace (backup), which are separate leaks, so we're measuring how well it works on passwords it hasn't seen.

## 4. How to Run
Needs Python 3.9 or newer.

```bash
pip install -r requirements.txt

# quick test on the small files in sample_data/ (no download)
python scripts/run_experiment.py --config configs/sample.yaml --outdir results/sample

# full experiment (download the lists first, takes about 45s)
bash scripts/fetch_data.sh
python scripts/run_experiment.py --config configs/default.yaml
python scripts/run_experiment.py --config configs/myspace.yaml --outdir results/myspace

# graphs
python scripts/make_figures.py results
python scripts/make_figures.py results/myspace

# demo for the presentation
python scripts/demo.py --hint danner

# website
python webapp/app.py
```

Results go in `results/`: `summary.json`, three CSV files, and `figures/`.

`rockyou.txt` (about 140 MB) and `data/raw/` are in the .gitignore. `fetch_data.sh` downloads them from SecLists.

### Website
The website is the front end for the project. Start it with:

```bash
pip install -r requirements.txt
python webapp/app.py
```

Then open http://127.0.0.1:8000 in a browser. The page opens right away and shows "Loading models" until the backend is ready. The first start takes about 30 seconds because it builds the guess tables, after that they're saved in `webapp/cache/` and it starts in about 10 seconds. It uses `rockyou.txt` from `data/raw/` or the project folder. If it can't find RockYou it runs on `sample_data/` instead (works, but the numbers are just for testing). Use `PORT=8080 python webapp/app.py` for a different port. We don't use 5000 because macOS uses it for AirPlay.

It has three tabs:
1. Test a password. Type a password (and a hint if you want the targeted attack) and it shows the guess number where the baseline, the PCFG and the targeted model would get it, how each one would make it (dictionary word + rule, or structure + pieces), and how long that would take on our Python code vs. a GPU with MD5, SHA-1 and bcrypt. It also shows the length, character types, L/D/S structure and the brute force strength for comparison.
2. Rules vs. model. What each method is, its first 15 guesses, a race of both attacks on the phpBB hashes, and the H1/H2/H3 results from `results/summary.json`.
3. Graphs. The figures from `results/figures/` for phpBB and MySpace.

How it gets the guess number without running a whole attack each time (`pwguess/strength.py`):
- Baseline: the baseline only has about 10.2 million unique guesses (100k words x 115 rules), so we make all of them once and save an 8 byte hash of each with its rank. A lookup is a binary search, and the rank is exact. We checked it against `BaselineGuesser.guesses()` on the first 300k guesses and they all matched.
- PCFG: we save the first 1M PCFG guesses the same way (exact rank). Past that we estimate the rank with the Monte Carlo method from Dell'Amico and Filippone (2015): sample 50k passwords from the PCFG and add up 1 / (n x sample probability) for every sample that's more likely than the password. On passwords inside the first 1M the estimate was within about 3% of the real rank.
- Targeted: just runs the targeted model on the hint for 2,000 guesses (fast).
- The race uses the same tables on the whole phpBB list, and the final numbers match the experiment (27,645 vs 46,468 cracked at 1M).
- GPU speeds are hashcat benchmarks for one RTX 4090 (Chick3nman's benchmark gist: MD5 164.1 GH/s, SHA-1 50.6 GH/s, bcrypt cost 5 184 kH/s). The "our code" speed is measured when the server starts.

Everything runs locally and passwords typed in the page don't leave the computer.

## 5. Files
```
README.md
requirements.txt
configs/
    default.yaml        full run, phpBB test set
    myspace.yaml        full run, MySpace test set
    sample.yaml         small run on sample_data/
pwguess/
    common.py           loading the lists, hashing, splitting passwords into L/D/S runs
    baseline.py         dictionary + rules attack
    pcfg.py             PCFG training and guessing
    targeted.py         targeted edit model + synthetic hint set
    evaluate.py         runs the attacks and gets the ranks
    stats.py            bootstrap CI and Wilcoxon test
    strength.py         guess number lookups for one password (used by the website)
scripts/
    fetch_data.sh       downloads the password lists
    run_experiment.py   runs E1-E3 and saves results
    make_figures.py     makes the 5 graphs
    demo.py             short demo
webapp/
    app.py              Flask backend (loads the models, /api/check, /api/compare, /api/figures)
    static/             the page: index.html, app.js, style.css
    cache/              saved guess tables (made on the first start, not in git)
sample_data/            small slices of RockYou and phpBB for the quick test
results/                our results and graphs (results/myspace for the MySpace run)
```

## 6. How Each Part Works
common.py: Loads the password lists, hashes them, and splits a password into runs of letters (L), digits (D) and symbols (S). For example `Password1!` becomes `L8 D1 S1` with the pieces `Password`, `1`, `!`. The PCFG is built on this.

baseline.py: Our version of a hashcat/John "straight mode + rules" attack. We wrote it in Python so we know the exact order of every guess, which we need for the H2 guess rank (hashcat doesn't give that per guess). The rules are based on best64: capitalize, add digits/years/symbols, leetspeak, doubling, and reversing. We picked them before testing and didn't change them after. It goes rule by rule (every word as is, then every word capitalized, and so on), which is the best order we could give the baseline.

pcfg.py: Learns how common each structure is (like `L6` or `L6D2`) and which strings fill each segment. The probability of a guess is P(structure) times the probability of each piece. Guesses come out from most to least likely using a heap and Weir's pivot method, so each guess shows up once and its position is its rank.

targeted.py: Splits RockYou passwords into prefix + transform(base word) + suffix and counts the most common templates. Given a hint it tries the hint in the most common templates first. The synthetic (hint, password) set is made by applying normal human edits to common words, so we don't need any real person's info.

evaluate.py / stats.py: One pass per method saves the rank of every cracked password. From that we get the guessing curve, the crack rate at any N, the ranks on shared cracks, and the unique cracks. We use a bootstrap 95% CI for crack rate (H1) and a paired Wilcoxon signed-rank test on ranks (H2).

## 7. Results
Full run, train on RockYou, test on phpBB, N = 1,000,000 guesses, MD5:

| | Baseline | PCFG |
|---|---|---|
| H1 crack rate at N = 1M | 14.99% (CI 14.83-15.16) | 25.20% (CI 25.00-25.41) |
| Unique cracks | 2,611 | 21,434 |
| H2 median rank on shared cracks | 31,455 | 35,334 |

- H1 supported. PCFG cracks 10.2 points more and the CIs don't overlap. MySpace shows the same thing (33.9% vs 27.9%).
- H2 not supported as written. On the passwords both crack the baseline is a little faster, since hand-written rules are already really good on the most common passwords. The PCFG wins on coverage instead: 21,434 passwords only it cracked vs 2,611 only the baseline cracked. The two curves are about the same until around 100k guesses and then the PCFG keeps going up.
- H3 supported. On 1,500 hint/password pairs the targeted model cracks 60.7% with a median of 186 guesses (2,000 guesses per hint). The generic baseline gets 52.9% (median 257,602) and the generic PCFG gets 42.3% (median 784,042) with 5,000,000 guesses.

The graphs are in `results/figures/`.

One limitation: RockYou is from 2009, so years like 2024 never show up in what the models learn. This hurts all three methods the same way so the comparison is still fair, but the real numbers would be higher with newer training data.

## 8. Ethics
- Only public lists that were already leaked (SecLists). We don't breach or scrape anything.
- No real targets. We only use the password strings, and the targeted test uses made-up hints.
- We make the hashes ourselves, we don't crack anyone else's hash file.
- We only report totals (crack rates and ranks), not lists of passwords. The raw lists aren't in the repo.
- The point is to help with password strength meters, blocklists, and password policies.

## 9. Settings
Every run uses seed 1331. All the sizes are in the YAML configs (`train_limit`, `dict_top_k`, `terminal_cap`, `structure_cap`, `eval.budget`, and the targeted sizes). `--quick` on `run_experiment.py` uses small sizes for a fast test.

## 10. References
1. M. Weir, S. Aggarwal, B. de Medeiros, B. Glodek. Password Cracking Using Probabilistic Context-Free Grammars. IEEE S&P, 2009.
2. W. Melicher et al. Fast, Lean, and Accurate: Modeling Password Guessability Using Neural Networks. USENIX Security, 2016.
3. B. Ur et al. Measuring Real-World Accuracies and Biases in Modeling Password Guessability. USENIX Security, 2015.
4. D. Miessler et al. SecLists. https://github.com/danielmiessler/SecLists
5. hashcat best64.rule. https://hashcat.net
6. M. Dell'Amico, M. Filippone. Monte Carlo Strength Evaluation: Fast and Reliable Password Checking. ACM CCS, 2015.
7. Chick3nman. RTX 4090 hashcat benchmark. https://gist.github.com/Chick3nman/32e662a5bb63bc4f51b847bb422222fd

Data (SecLists, `Passwords/Leaked-Databases/`):
- RockYou (train), about 14M: `rockyou.txt.tar.gz`
- phpBB (test), about 180K: `phpbb.txt`
- MySpace (test backup), about 37K: `myspace.txt`
