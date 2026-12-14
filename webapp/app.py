# Website for the project. Flask backend + a plain HTML/JS page.
#
# Usage (from the project folder):
#   python webapp/app.py
# then open http://127.0.0.1:8000
#
# The first start builds the guess tables (about 30s with the full RockYou)
# and saves them in webapp/cache/, after that it starts in about 10s.
# If data/raw/rockyou.txt isn't there it uses sample_data/ instead.

import json
import math
import os
import sys
import threading
import time

import yaml
from flask import Flask, jsonify, request, send_from_directory, abort

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from pwguess import baseline, strength
from pwguess.common import readPasswords, loadUnique
from pwguess.pcfg import PCFG
from pwguess.targeted import TargetedEditModel

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(HERE, 'cache')
RESULTS = os.path.join(ROOT, 'results')

# How many hint-based variations the targeted attack generates and ranks for a
# single check. Bigger reaches rarer passwords (e.g. "danner123444" needs a
# suffix that only shows up far down the list) but is a little slower per check.
# The targeted model is trained with at least this many edit templates, since
# it can't produce more unique guesses than it has templates.
# Change it here, override at launch with TARGETED_BUDGET=50000 python webapp/app.py,
# or adjust it live in the page's "targeted budget" box during the demo.
TARGETED_BUDGET = int(os.environ.get('TARGETED_BUDGET', 100000))

app = Flask(__name__, static_folder=os.path.join(HERE, 'static'), static_url_path='/static')

# everything the models need, filled in by loadModels()
state = {'ready': False, 'step': 'starting', 'error': None}


def log(msg):
    print(f'[{time.strftime("%H:%M:%S")}] {msg}', flush=True)
    state['step'] = msg


def findFile(path):
    # looks in the config path first, then the project folder (some of us
    # keep rockyou.txt there instead of data/raw/)
    for p in (os.path.join(ROOT, path), os.path.join(ROOT, os.path.basename(path))):
        if os.path.exists(p):
            return p
    return None


def pickConfig():
    # full config if RockYou is downloaded, otherwise the sample one
    with open(os.path.join(ROOT, 'configs', 'default.yaml')) as f:
        cfg = yaml.safe_load(f)
    train = findFile(cfg['data']['train'])
    if train:
        cfg['data']['train'] = train
        test = findFile(cfg['data']['test'])
        if test:
            cfg['data']['test'] = test
        else:
            # full models but no phpbb.txt, race on the small phpBB slice
            cfg['data']['test'] = os.path.join(ROOT, 'sample_data', 'phpbb_sample_2k.txt')
            cfg['data']['test_name'] = 'phpbb_sample'
        return cfg, 'full'
    with open(os.path.join(ROOT, 'configs', 'sample.yaml')) as f:
        return yaml.safe_load(f), 'sample'


def loadModels():
    try:
        cfg, mode = pickConfig()
        trainPath = os.path.join(ROOT, cfg['data']['train'])
        testPath = os.path.join(ROOT, cfg['data']['test'])
        budget = cfg['eval']['budget']
        state['mode'] = mode
        state['budget'] = budget

        log(f'loading training passwords ({mode} mode)')
        train = list(readPasswords(trainPath, cfg['data']['train_limit']))

        log('building the baseline (dictionary + rules)')
        dictionary = baseline.loadDictionary(trainPath, cfg['baseline']['dict_top_k'])
        guesser = baseline.BaselineGuesser(dictionary)
        state['dictionary'] = dictionary
        state['rules'] = [name for name, rule in guesser.rules]

        log('training the PCFG')
        pcfg = PCFG(terminalCap=cfg['pcfg']['terminal_cap'],
                    structureCap=cfg['pcfg']['structure_cap'],
                    minCount=cfg['pcfg']['min_count']).train(train)

        log('training the targeted model')
        # Keep at least TARGETED_BUDGET templates so the tester's budget can
        # actually be reached (the model can't emit more unique guesses than it
        # has templates).
        templateCap = max(cfg['targeted']['template_cap'], TARGETED_BUDGET)
        tmodel = TargetedEditModel(minBaseLen=cfg['targeted']['min_base_len'],
                                   templateCap=templateCap).train(train)
        del train

        # file names include the sizes so a config change makes new tables
        tag = f'{mode}_{cfg["baseline"]["dict_top_k"]}_{cfg["data"]["train_limit"]}_{cfg["pcfg"]["terminal_cap"]}_{cfg["pcfg"]["structure_cap"]}'
        log('baseline guess table (slow the first time, then cached)')
        baseTable = strength.loadOrBuild(os.path.join(CACHE, f'baseline_{tag}.npz'),
                                         lambda: strength.buildBaselineTable(guesser))
        log('PCFG guess table (slow the first time, then cached)')
        pcfgTable = strength.loadOrBuild(os.path.join(CACHE, f'pcfg_{tag}_{budget}.npz'),
                                         lambda: strength.buildPcfgTable(pcfg, budget))

        log('sampling from the PCFG for the rank estimates')
        scorer = strength.PcfgScorer(pcfg)

        log('ranking the test set for the race')
        test = loadUnique(testPath, cfg['data']['test_limit'])
        state['testName'] = cfg['data']['test_name']
        state['testSize'] = len(test)
        state['testBase'] = sorted(r for r in baseTable.ranksOfMany(test) if r > 0)
        state['testPcfg'] = sorted(r for r in pcfgTable.ranksOfMany(test) if r > 0)
        state['firstGuesses'] = {
            'baseline': list(guesser.guesses(15)),
            'pcfg': list(pcfg.guesses(15)),
        }
        state['race'] = buildRace(test, baseTable, pcfgTable, budget)

        state['pythonRate'] = strength.measureRate()
        state.update(guesser=guesser, pcfg=pcfg, tmodel=tmodel, baseTable=baseTable,
                     pcfgTable=pcfgTable, scorer=scorer)
        state['ready'] = True
        log('ready')
    except Exception as e:
        state['error'] = repr(e)
        log(f'failed: {e!r}')
        raise


def buildRace(test, baseTable, pcfgTable, budget):
    # crack counts at each budget plus the first few cracks of each method
    base = baseTable.ranksOfMany(test)
    pcfg = pcfgTable.ranksOfMany(test)
    steps = []
    b = 10
    while b < budget:
        steps.append(b)
        b = int(b * 1.5)
    steps.append(budget)
    points = []
    for s in steps:
        points.append({
            'budget': s,
            'baseline': int(((base > 0) & (base <= s)).sum()),
            'pcfg': int(((pcfg > 0) & (pcfg <= s)).sum()),
        })
    return {'points': points, 'total': len(test)}


def ruleText(name):
    # turns a rule name like 'c$+123' into words
    if name == ':':
        return 'the word as is'
    if name == 'c':
        return 'capitalize the first letter'
    if name == 'u':
        return 'all uppercase'
    if name.startswith('c$+'):
        return f'capitalize and add "{name[3:]}" at the end'
    if name.startswith('$+'):
        return f'add "{name[2:]}" at the end'
    if name.startswith('^'):
        return f'add "{name[1:]}" at the start'
    names = {
        'leet': 'leetspeak (a->@ e->3 i->1 o->0 s->$)',
        'leet_light': 'light leetspeak (a->@ o->0)',
        'cleet': 'capitalize + leetspeak',
        'dup': 'write the word twice',
        'rev': 'reverse the word',
        'cap$1': 'capitalize and add "1"',
        'cap$!': 'capitalize and add "!"',
        '$1!': 'add "1!" at the end',
    }
    return names.get(name, name)


def percentCrackedBy(sortedRanks, rank):
    # fraction of the test set this method had cracked by this guess number
    if rank is None:
        return None
    lo, hi = 0, len(sortedRanks)
    while lo < hi:
        mid = (lo + hi) // 2
        if sortedRanks[mid] <= rank:
            lo = mid + 1
        else:
            hi = mid
    return lo / state['testSize']


def checkPassword(pw, hint, targetedBudget=None):
    budget = state['budget']
    out = {
        'password': pw,
        'info': strength.describe(pw),
        'bruteForce': strength.bruteForce(pw),
        'budget': budget,
        'testName': state['testName'],
    }
    out['bruteForce']['times'] = strength.timeToCrack(out['bruteForce']['guesses'] / 2, state['pythonRate'])

    # baseline: exact rank from the table
    table = state['baseTable']
    i = table.lookup(pw)
    if i is None:
        out['baseline'] = {'found': False, 'rank': None, 'listSize': table.size()}
    else:
        rank = int(table.ranks[i])
        word = state['dictionary'][int(table.extra['word'][i])]
        rule = state['rules'][int(table.extra['rule'][i])]
        out['baseline'] = {
            'found': True, 'rank': rank, 'word': word, 'rule': rule,
            'ruleText': ruleText(rule), 'listSize': table.size(),
            'inBudget': rank <= budget,
            'times': strength.timeToCrack(rank, state['pythonRate']),
            'pctTest': percentCrackedBy(state['testBase'], rank),
        }

    # PCFG: exact rank in the first N guesses, estimated after that
    sc = state['scorer'].score(pw)
    p = {'found': False, 'rank': None, 'exact': False, 'structure': sc['structure'],
         'parts': sc['parts'], 'reason': sc['reason'],
         'structureP': sc.get('structureP'), 'structureRank': sc.get('structureRank'),
         'numStructures': len(state['pcfg'].structLogP)}
    exact = state['pcfgTable'].rankOf(pw)
    if sc['logp'] is not None:
        p['found'] = True
        p['probability'] = math.exp(sc['logp'])
        p['exact'] = exact is not None
        p['rank'] = exact if exact is not None else state['scorer'].estimateRank(sc['logp'])
        p['inBudget'] = p['rank'] <= budget
        p['times'] = strength.timeToCrack(p['rank'], state['pythonRate'])
        p['pctTest'] = percentCrackedBy(state['testPcfg'], min(p['rank'], budget))
    out['pcfg'] = p

    # targeted: only if a hint was given
    if hint:
        # budget from the request if given, else the server default. The model
        # can only emit as many unique guesses as it has edit templates, so
        # report the number actually generated -- that keeps "Not in N" exact.
        requested = targetedBudget if targetedBudget else TARGETED_BUDGET
        tb = max(1, int(requested))
        guesses = list(state['tmodel'].guesses(hint, tb))
        rank = guesses.index(pw) + 1 if pw in guesses else None
        out['targeted'] = {'hint': hint, 'budget': len(guesses), 'requestedBudget': tb,
                           'rank': rank, 'firstGuesses': guesses[:10],
                           'times': strength.timeToCrack(rank, state['pythonRate']) if rank else None}

    out['winner'] = pickWinner(out)
    return out


def pickWinner(out):
    ranks = {}
    if out['baseline']['found']:
        ranks['Baseline (rules)'] = out['baseline']['rank']
    if out['pcfg']['found']:
        ranks['PCFG (learned)'] = out['pcfg']['rank']
    t = out.get('targeted')
    if t and t['rank']:
        ranks['Targeted (learned + hint)'] = t['rank']
    if not ranks:
        return None
    best = min(ranks, key=ranks.get)
    return {'method': best, 'rank': ranks[best]}


@app.route('/')
def index():
    return send_from_directory(app.static_folder, 'index.html')


@app.route('/api/status')
def status():
    return jsonify({'ready': state['ready'], 'step': state['step'], 'error': state['error'],
                    'mode': state.get('mode'), 'targetedBudget': TARGETED_BUDGET})


@app.route('/api/check', methods=['POST'])
def check():
    if not state['ready']:
        return jsonify({'error': 'models are still loading'}), 503
    data = request.get_json(force=True) or {}
    pw = data.get('password', '')
    hint = (data.get('hint') or '').strip()
    if not pw or len(pw) > 64:
        return jsonify({'error': 'type a password (1 to 64 characters)'}), 400
    targetedBudget = data.get('targetedBudget')
    try:
        targetedBudget = int(targetedBudget) if targetedBudget else None
    except (TypeError, ValueError):
        targetedBudget = None
    return jsonify(checkPassword(pw, hint, targetedBudget))


@app.route('/api/compare')
def compare():
    if not state['ready']:
        return jsonify({'error': 'models are still loading'}), 503
    summaries = {}
    for name, folder in (('phpbb', RESULTS), ('myspace', os.path.join(RESULTS, 'myspace'))):
        path = os.path.join(folder, 'summary.json')
        if os.path.exists(path):
            with open(path) as f:
                summaries[name] = json.load(f)
    return jsonify({
        'summaries': summaries,
        'firstGuesses': state['firstGuesses'],
        'race': state['race'],
        'testName': state['testName'],
        'mode': state['mode'],
        'numRules': len(state['rules']),
        'dictSize': len(state['dictionary']),
        'baselineListSize': state['baseTable'].size(),
        'numStructures': len(state['pcfg'].structLogP),
        'pythonRate': state['pythonRate'],
    })


@app.route('/api/figures')
def figures():
    out = {}
    for name, folder in (('phpbb', RESULTS), ('myspace', os.path.join(RESULTS, 'myspace'))):
        figDir = os.path.join(folder, 'figures')
        if os.path.isdir(figDir):
            out[name] = sorted(f for f in os.listdir(figDir) if f.endswith('.png'))
    return jsonify(out)


@app.route('/figures/<dataset>/<name>')
def figure(dataset, name):
    folders = {'phpbb': RESULTS, 'myspace': os.path.join(RESULTS, 'myspace')}
    if dataset not in folders:
        abort(404)
    return send_from_directory(os.path.join(folders[dataset], 'figures'), name)


if __name__ == '__main__':
    # load in the background so the page opens right away
    # (not port 5000, macOS uses that for AirPlay)
    threading.Thread(target=loadModels, daemon=True).start()
    port = int(os.environ.get('PORT', 8000))
    print(f'open http://127.0.0.1:{port}', flush=True)
    app.run(host='127.0.0.1', port=port, debug=False)
