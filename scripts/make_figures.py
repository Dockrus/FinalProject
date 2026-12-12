# Makes the graphs for the report from the results folder.
# Run run_experiment.py first.
#
# Usage: python scripts/make_figures.py results
#
# Saves to results/figures/:
#   fig1_guessing_curve.png - crack rate vs number of guesses (H1)
#   fig2_crackrate_bar.png  - crack rate at N with 95% CI (H1)
#   fig3_unique_cracks.png  - what only PCFG / both / only baseline cracked
#   fig4_guessrank_box.png  - guess ranks on the shared cracks (H2)
#   fig5_targeted.png       - targeted vs generic (H3)

import csv
import json
import os
import sys

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np

RESULTS = sys.argv[1] if len(sys.argv) > 1 else 'results'
FIG_DIR = os.path.join(RESULTS, 'figures')
os.makedirs(FIG_DIR, exist_ok=True)

# same colors in every graph (color blind safe)
BASE_COLOR = '#E69F00'    # orange = baseline
PCFG_COLOR = '#0072B2'    # blue = PCFG
TARGET_COLOR = '#009E73'  # green = targeted
plt.rcParams.update({'figure.dpi': 130, 'font.size': 11, 'axes.grid': True, 'grid.alpha': 0.3})


def loadSummary():
    with open(os.path.join(RESULTS, 'summary.json')) as f:
        return json.load(f)


def loadCurve():
    budgets, base, pcfg = [], [], []
    with open(os.path.join(RESULTS, 'guessing_curve.csv')) as f:
        for row in csv.DictReader(f):
            budgets.append(int(row['budget']))
            base.append(float(row['baseline_crack_rate']) * 100)
            pcfg.append(float(row['pcfg_crack_rate']) * 100)
    return np.array(budgets), np.array(base), np.array(pcfg)


def loadSharedRanks():
    ranksPcfg, ranksBase = [], []
    with open(os.path.join(RESULTS, 'shared_ranks.csv')) as f:
        for row in csv.DictReader(f):
            ranksPcfg.append(int(row['rank_pcfg']))
            ranksBase.append(int(row['rank_baseline']))
    return np.array(ranksPcfg), np.array(ranksBase)


def labelBars(ax, bars, values, offset, text):
    # puts the number on top of each bar
    for bar, v in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2, offset(v), text(v),
                ha='center', va='bottom', fontweight='bold')


def guessingCurve(s):
    budgets, base, pcfg = loadCurve()
    fig, ax = plt.subplots(figsize=(7, 4.5))
    ax.plot(budgets, base, '-o', color=BASE_COLOR, label='Baseline (dict + rules)', ms=4)
    ax.plot(budgets, pcfg, '-s', color=PCFG_COLOR, label='PCFG (learned)', ms=4)
    ax.set_xscale('log')
    ax.set_xlabel('Guess budget N (log scale)')
    ax.set_ylabel('Crack rate (%)')
    ax.set_title(f'Guessing curve on {s["test"]["name"]} ({s["test"]["n_unique"]:,} passwords)')
    ax.legend(loc='upper left')
    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, 'fig1_guessing_curve.png'))
    plt.close(fig)


def crackRateBar(s):
    e1 = s['E1_H1_coverage']
    values = [e1['baseline']['crack_rate'] * 100, e1['pcfg']['crack_rate'] * 100]
    cis = [e1['baseline']['ci95'], e1['pcfg']['ci95']]
    # error bars need the distance below and above the value
    err = [[v - ci[0] * 100 for v, ci in zip(values, cis)],
           [ci[1] * 100 - v for v, ci in zip(values, cis)]]

    fig, ax = plt.subplots(figsize=(5, 4.5))
    bars = ax.bar(['Baseline', 'PCFG'], values, color=[BASE_COLOR, PCFG_COLOR], yerr=err, capsize=6)
    labelBars(ax, bars, values, lambda v: v + 0.4, lambda v: f'{v:.1f}%')
    ax.set_ylabel('Crack rate (%)')
    ax.set_title(f'H1: Coverage at N={e1["budget"]:,} (95% CI)')
    ax.set_ylim(0, max(values) * 1.25)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, 'fig2_crackrate_bar.png'))
    plt.close(fig)


def uniqueCracks(s):
    unique = s['unique_cracks']
    values = [unique['only_pcfg'], unique['both'], unique['only_baseline']]

    fig, ax = plt.subplots(figsize=(6, 4.5))
    bars = ax.bar(['Only PCFG', 'Both', 'Only baseline'], values,
                  color=[PCFG_COLOR, '#999999', BASE_COLOR])
    labelBars(ax, bars, values, lambda v: v + max(values) * 0.01, lambda v: f'{v:,}')
    ax.set_ylabel('Passwords cracked')
    ax.set_title('Coverage split: who cracks what (within budget)')
    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, 'fig3_unique_cracks.png'))
    plt.close(fig)


def rankBoxPlot(s):
    ranksPcfg, ranksBase = loadSharedRanks()
    fig, ax = plt.subplots(figsize=(6, 4.5))
    box = ax.boxplot([ranksBase, ranksPcfg], showfliers=False, patch_artist=True, widths=0.5)
    ax.set_xticks([1, 2])
    ax.set_xticklabels(['Baseline', 'PCFG'])
    for patch, color in zip(box['boxes'], [BASE_COLOR, PCFG_COLOR]):
        patch.set_facecolor(color)
        patch.set_alpha(0.7)
    ax.set_yscale('log')
    ax.set_ylabel('Guess rank (log scale)')
    ax.set_title(f'H2: Guess rank on {s["E2_H2_efficiency"]["n_shared_cracks"]:,} shared cracks')
    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, 'fig4_guessrank_box.png'))
    plt.close(fig)


def targetedBars(s):
    e3 = s['E3_H3_targeted']
    names = ['Targeted\n(edit model)', 'Generic\nbaseline', 'Generic\nPCFG']
    groups = ['targeted', 'generic_baseline', 'generic_pcfg']
    rates = [e3[g]['crack_rate'] * 100 for g in groups]
    medians = [e3[g]['median_rank'] for g in groups]
    colors = [TARGET_COLOR, BASE_COLOR, PCFG_COLOR]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4.5))
    bars = ax1.bar(names, rates, color=colors)
    labelBars(ax1, bars, rates, lambda v: v + 0.6, lambda v: f'{v:.1f}%')
    ax1.set_ylabel('Crack rate (%)')
    ax1.set_title('H3: Crack rate on synthetic hint set')
    ax1.set_ylim(0, max(rates) * 1.25)

    bars = ax2.bar(names, medians, color=colors)
    labelBars(ax2, bars, medians, lambda v: v * 1.1, lambda v: f'{int(v):,}')
    ax2.set_yscale('log')
    ax2.set_ylabel('Median guess rank (log scale, lower = better)')
    ax2.set_title('H3: Guesses to crack (median)')

    fig.suptitle(f'Targeted vs. generic attacks ({e3["n_pairs"]:,} hint-password pairs)', y=1.02)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, 'fig5_targeted.png'), bbox_inches='tight')
    plt.close(fig)


def main():
    s = loadSummary()
    guessingCurve(s)
    crackRateBar(s)
    uniqueCracks(s)
    rankBoxPlot(s)
    targetedBars(s)
    print(f'wrote 5 figures to {FIG_DIR}/')


if __name__ == '__main__':
    main()
