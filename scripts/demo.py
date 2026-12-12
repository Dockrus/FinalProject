# Short demo for the presentation.
# 1. Shows the first few passwords each untargeted attack cracks and at what guess.
# 2. Shows a targeted attack: the first guesses for a hint and how long it
#    takes to crack a password made from that hint.
#
# Usage:
#   python scripts/demo.py
#   python scripts/demo.py --hint danner

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pwguess import baseline
from pwguess.common import buildHashIndex, hashPassword, readPasswords, loadUnique
from pwguess.pcfg import PCFG
from pwguess.targeted import TargetedEditModel

TRAIN = 'data/raw/rockyou.txt'
TEST = 'data/raw/phpbb.txt'


def showFirstCracks(name, guesses, hashIndex, scheme, howMany=6):
    remaining = dict(hashIndex)
    shown = 0
    rank = 0
    print(f'\n{name}: first few cracks')
    for guess in guesses:
        rank += 1
        pw = remaining.pop(hashPassword(guess, scheme), None)
        if pw is not None:
            print(f'    cracked {pw!r:22} at guess #{rank:,}')
            shown += 1
            if shown >= howMany:
                break


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--hint', default='summer')
    parser.add_argument('--train-limit', type=int, default=500000)
    parser.add_argument('--demo-budget', type=int, default=200000)
    args = parser.parse_args()
    scheme = 'md5'

    print('=== pwguess demo: cracking an MD5 hash file offline ===')

    print(f'\nLoading part of the test leak ({TEST})')
    test = loadUnique(TEST, 3000)
    hashIndex = buildHashIndex(test, scheme)
    print(f'{len(hashIndex)} password hashes to crack (we only see the hashes)')
    print(f'example hash: {next(iter(hashIndex))} (md5)')

    print('\nBuilding the baseline and training the PCFG...')
    dictionary = baseline.loadDictionary(TRAIN, 30000)
    base = baseline.BaselineGuesser(dictionary)
    pcfg = PCFG(terminalCap=20000, structureCap=1500).train(readPasswords(TRAIN, args.train_limit))

    showFirstCracks('Baseline', base.guesses(args.demo_budget), hashIndex, scheme)
    showFirstCracks('PCFG', pcfg.guesses(args.demo_budget), hashIndex, scheme)

    print('\nMost common structures the PCFG learned (L=letters, D=digits, S=symbols):')
    for struct, p in pcfg.topStructures(6):
        name = ''.join(f'{c}{n}' for c, n in struct)
        print(f'    {name:12} p={p:.4f}')

    print(f'\nTargeted attack, the attacker knows the hint {args.hint!r}')
    model = TargetedEditModel().train(readPasswords(TRAIN, args.train_limit))
    print(f'learned {model.numTemplates()} edit templates. First guesses:')
    for i, guess in enumerate(model.guesses(args.hint, 15), 1):
        print(f'    guess #{i:2}: {guess}')

    # Crack a password made from the hint. We use 123 instead of a year like
    # 2024 because RockYou is from 2009 and doesn't have recent years.
    secret = args.hint.capitalize() + '123'
    target = hashPassword(secret, scheme)
    rank = None
    for i, guess in enumerate(model.guesses(args.hint, 5000), 1):
        if hashPassword(guess, scheme) == target:
            rank = i
            break

    print(f'\nSecret password made from the hint: {secret!r}')
    if rank:
        print(f'cracked at guess #{rank}')
    else:
        print('not found in 5000 guesses')


if __name__ == '__main__':
    main()
