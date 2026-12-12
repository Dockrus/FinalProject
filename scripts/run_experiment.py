# Runs the whole experiment (E1, E2, E3) and saves the results.
#
# Usage:
#   python scripts/run_experiment.py --config configs/default.yaml
#   python scripts/run_experiment.py --config configs/default.yaml --quick
#
# Writes summary.json and the CSV files to results/ (or --outdir).
# Run make_figures.py after this to get the graphs.

import argparse
import json
import os
import sys
import time

import yaml

# so "import pwguess" works when running from the repo folder
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pwguess import baseline
from pwguess import evaluate
from pwguess import stats
from pwguess.common import buildHashIndex, readPasswords, loadUnique
from pwguess.pcfg import PCFG
from pwguess.targeted import TargetedEditModel, buildSyntheticSet, commonBaseWords


def log(msg):
    print(f'[{time.strftime("%H:%M:%S")}] {msg}', flush=True)


def structToString(struct):
    # (('L', 6), ('D', 2)) -> 'L6D2'
    return ''.join(f'{c}{n}' for c, n in struct)


def csvSafe(text):
    return text.replace(',', '%2C')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', default='configs/default.yaml')
    parser.add_argument('--outdir', default='results')
    parser.add_argument('--quick', action='store_true', help='small sizes for a fast test run')
    args = parser.parse_args()

    with open(args.config) as f:
        cfg = yaml.safe_load(f)

    if args.quick:
        cfg['data']['train_limit'] = 200000
        cfg['data']['test_limit'] = 5000
        cfg['baseline']['dict_top_k'] = 20000
        cfg['pcfg']['terminal_cap'] = 10000
        cfg['pcfg']['structure_cap'] = 1000
        cfg['eval']['budget'] = 100000
        cfg['targeted']['n_base_words'] = 300
        cfg['targeted']['generic_budget'] = 500000

    os.makedirs(args.outdir, exist_ok=True)
    scheme = cfg['hash_scheme']
    trainPath = cfg['data']['train']
    testPath = cfg['data']['test']
    trainLimit = cfg['data']['train_limit']
    budget = cfg['eval']['budget']

    summary = {'config': cfg, 'generated_at': time.strftime('%Y-%m-%d %H:%M:%S')}

    # Test set (the "stolen" hashes). Never used for training.
    log(f'loading test set: {testPath}')
    testPasswords = loadUnique(testPath, cfg['data']['test_limit'])
    hashIndex = buildHashIndex(testPasswords, scheme)
    numTest = len(hashIndex)
    log(f'test: {numTest} unique passwords ({cfg["data"]["test_name"]})')
    summary['test'] = {'name': cfg['data']['test_name'], 'n_unique': numTest}

    # Baseline
    log(f'building baseline dictionary (top {cfg["baseline"]["dict_top_k"]})')
    dictionary = baseline.loadDictionary(trainPath, cfg['baseline']['dict_top_k'])
    base = baseline.BaselineGuesser(dictionary)
    log(f'baseline: {len(dictionary)} words x {base.numRules()} rules')

    # PCFG
    log(f'training PCFG on {trainLimit} passwords')
    start = time.time()
    pcfg = PCFG(terminalCap=cfg['pcfg']['terminal_cap'],
                structureCap=cfg['pcfg']['structure_cap'],
                minCount=cfg['pcfg']['min_count'])
    pcfg.train(readPasswords(trainPath, trainLimit))
    log(f'PCFG trained in {time.time() - start:.1f}s: {pcfg.numStructures()} structures, '
        f'{pcfg.numTerminalTypes()} terminal types')
    summary['pcfg_model'] = {
        'n_structures': pcfg.numStructures(),
        'n_terminal_types': pcfg.numTerminalTypes(),
        'top_structures': [(structToString(s), round(p, 5)) for s, p in pcfg.topStructures(10)],
    }

    # E1 / E2: untargeted attack
    log(f'E1/E2: baseline attack, budget={budget}')
    start = time.time()
    crackedBase, usedBase = evaluate.runAttack(base.guesses(budget), hashIndex, budget, scheme)
    log(f'  baseline cracked {len(crackedBase)} in {usedBase} guesses ({time.time() - start:.1f}s)')

    log(f'E1/E2: PCFG attack, budget={budget}')
    start = time.time()
    crackedPcfg, usedPcfg = evaluate.runAttack(pcfg.guesses(budget), hashIndex, budget, scheme)
    log(f'  PCFG cracked {len(crackedPcfg)} in {usedPcfg} guesses ({time.time() - start:.1f}s)')

    budgets = evaluate.logBudgets(budget, cfg['eval']['curve_points_per_decade'])
    curveBase = evaluate.guessingCurve(crackedBase, numTest, budgets)
    curvePcfg = evaluate.guessingCurve(crackedPcfg, numTest, budgets)

    # H1: crack rate at the full budget with a bootstrap CI
    hitsBase = [1 if (p in crackedBase and crackedBase[p] <= budget) else 0 for p in hashIndex.values()]
    hitsPcfg = [1 if (p in crackedPcfg and crackedPcfg[p] <= budget) else 0 for p in hashIndex.values()]
    rateBase, lowBase, highBase = stats.bootstrapCI(hitsBase)
    ratePcfg, lowPcfg, highPcfg = stats.bootstrapCI(hitsPcfg)

    # H2: compare ranks on passwords both of them cracked
    ranksPcfg, ranksBase, shared = evaluate.sharedRanks(crackedPcfg, crackedBase)
    wStat, wP, medDiff = stats.wilcoxonTest(ranksPcfg, ranksBase)

    summary['E1_H1_coverage'] = {
        'budget': budget,
        'baseline': {'cracked': len(crackedBase), 'crack_rate': round(rateBase, 5),
                     'ci95': [round(lowBase, 5), round(highBase, 5)]},
        'pcfg': {'cracked': len(crackedPcfg), 'crack_rate': round(ratePcfg, 5),
                 'ci95': [round(lowPcfg, 5), round(highPcfg, 5)]},
        'pcfg_minus_baseline': round(ratePcfg - rateBase, 5),
        'ci_disjoint': bool(lowPcfg > highBase or lowBase > highPcfg),
    }
    summary['E2_H2_efficiency'] = {
        'n_shared_cracks': len(shared),
        'median_rank_pcfg': evaluate.median(ranksPcfg),
        'median_rank_baseline': evaluate.median(ranksBase),
        'median_rank_diff_pcfg_minus_baseline': medDiff,
        'wilcoxon_stat': wStat,
        'wilcoxon_p': wP,
    }
    summary['unique_cracks'] = {
        'only_pcfg': len(set(crackedPcfg) - set(crackedBase)),
        'only_baseline': len(set(crackedBase) - set(crackedPcfg)),
        'both': len(shared),
    }

    # E3: targeted attack
    log('E3: building synthetic (hint -> password) set')
    baseWords = commonBaseWords(readPasswords(trainPath),
                                numWords=cfg['targeted']['n_base_words'],
                                minLen=cfg['targeted']['base_word_min_len'],
                                maxLen=cfg['targeted']['base_word_max_len'])
    synth = buildSyntheticSet(baseWords, seed=cfg['seed'])
    log(f'  {len(synth)} (hint, password) pairs')

    log('E3: training targeted edit model')
    tmodel = TargetedEditModel(minBaseLen=cfg['targeted']['min_base_len'],
                               templateCap=cfg['targeted']['template_cap'])
    tmodel.train(readPasswords(trainPath, trainLimit))
    log(f'  {tmodel.numTemplates()} edit templates')

    targetBudget = cfg['targeted']['budget']
    genericBudget = cfg['targeted']['generic_budget']

    log(f'E3: targeted model (budget {targetBudget} per hint)')
    resTargeted = evaluate.runTargeted(tmodel, synth, targetBudget, scheme)
    log(f'  targeted: crack_rate={resTargeted["crack_rate"]:.3f} median_rank={resTargeted["median_rank"]}')

    log(f'E3: generic baseline on synthetic set (budget={genericBudget})')
    resBase = evaluate.runGenericOnPairs(base.guesses(genericBudget), synth, genericBudget, scheme)
    log(f'  generic baseline: crack_rate={resBase["crack_rate"]:.3f} median_rank={resBase["median_rank"]}')

    log(f'E3: generic PCFG on synthetic set (budget={genericBudget})')
    resPcfg = evaluate.runGenericOnPairs(pcfg.guesses(genericBudget), synth, genericBudget, scheme)
    log(f'  generic PCFG: crack_rate={resPcfg["crack_rate"]:.3f} median_rank={resPcfg["median_rank"]}')

    keys = ('n_cracked', 'crack_rate', 'median_rank', 'mean_rank')
    summary['E3_H3_targeted'] = {
        'n_pairs': len(synth),
        'targeted_budget_per_hint': targetBudget,
        'generic_budget': genericBudget,
        'targeted': {k: resTargeted[k] for k in keys},
        'generic_baseline': {k: resBase[k] for k in keys},
        'generic_pcfg': {k: resPcfg[k] for k in keys},
    }

    # Save everything
    with open(os.path.join(args.outdir, 'summary.json'), 'w') as f:
        json.dump(summary, f, indent=2, default=str)

    with open(os.path.join(args.outdir, 'guessing_curve.csv'), 'w') as f:
        f.write('budget,baseline_crack_rate,pcfg_crack_rate\n')
        for (b, rb), (b2, rp) in zip(curveBase, curvePcfg):
            f.write(f'{b},{rb:.6f},{rp:.6f}\n')

    with open(os.path.join(args.outdir, 'shared_ranks.csv'), 'w') as f:
        f.write('password,rank_pcfg,rank_baseline\n')
        for pw, a, b in zip(shared, ranksPcfg, ranksBase):
            f.write(f'{csvSafe(pw).replace(chr(10), " ")},{a},{b}\n')

    with open(os.path.join(args.outdir, 'targeted_ranks.csv'), 'w') as f:
        f.write('hint,password,targeted_rank,generic_bl_rank,generic_pcfg_rank\n')
        for (hint, pw), r in zip(synth, resTargeted['ranks']):
            rBase = resBase['rank_of'].get(pw, '')
            rPcfg = resPcfg['rank_of'].get(pw, '')
            f.write(f'{csvSafe(hint)},{csvSafe(pw)},{r if r else ""},{rBase},{rPcfg}\n')

    log(f'wrote results to {args.outdir}/')
    printResults(summary)


def printResults(s):
    e1 = s['E1_H1_coverage']
    e2 = s['E2_H2_efficiency']
    unique = s['unique_cracks']
    e3 = s['E3_H3_targeted']

    print('\n=== Results ===')
    print(f'\nH1: crack rate at N={e1["budget"]:,} (test={s["test"]["name"]}, '
          f'{s["test"]["n_unique"]:,} passwords)')
    print(f'  baseline: {e1["baseline"]["crack_rate"] * 100:6.2f}%  '
          f'CI95 {tuple(round(x * 100, 2) for x in e1["baseline"]["ci95"])}  '
          f'({e1["baseline"]["cracked"]:,} cracked)')
    print(f'  PCFG:     {e1["pcfg"]["crack_rate"] * 100:6.2f}%  '
          f'CI95 {tuple(round(x * 100, 2) for x in e1["pcfg"]["ci95"])}  '
          f'({e1["pcfg"]["cracked"]:,} cracked)')
    print(f'  PCFG - baseline = {e1["pcfg_minus_baseline"] * 100:+.2f} points '
          f'(CIs disjoint: {e1["ci_disjoint"]})')

    print(f'\nH2: guess ranks on {e2["n_shared_cracks"]:,} passwords both cracked')
    print(f'  median rank  PCFG={e2["median_rank_pcfg"]}  baseline={e2["median_rank_baseline"]}')
    print(f'  Wilcoxon p={e2["wilcoxon_p"]}  '
          f'median(PCFG - baseline)={e2["median_rank_diff_pcfg_minus_baseline"]}')
    print(f'  only PCFG={unique["only_pcfg"]:,}  only baseline={unique["only_baseline"]:,}  '
          f'both={unique["both"]:,}')

    print(f'\nH3: targeted attack on {e3["n_pairs"]:,} (hint, password) pairs')
    print(f'  targeted ({e3["targeted_budget_per_hint"]} per hint): '
          f'{e3["targeted"]["crack_rate"] * 100:5.1f}%  median rank={e3["targeted"]["median_rank"]}')
    print(f'  generic baseline ({e3["generic_budget"]:,}): '
          f'{e3["generic_baseline"]["crack_rate"] * 100:5.1f}%  '
          f'median rank={e3["generic_baseline"]["median_rank"]}')
    print(f'  generic PCFG ({e3["generic_budget"]:,}): '
          f'{e3["generic_pcfg"]["crack_rate"] * 100:5.1f}%  '
          f'median rank={e3["generic_pcfg"]["median_rank"]}')


if __name__ == '__main__':
    main()
