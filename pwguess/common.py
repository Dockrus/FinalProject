import hashlib
import os

# Helper functions used by everything else: loading the password lists,
# hashing, and splitting a password into letter/digit/symbol runs.
#
# We act like an offline attacker who stole a hash file. To fake the breach we
# hash the test passwords ourselves (MD5, no salt) and then try to crack them.


def charClass(ch):
    # L = letter, D = digit, S = anything else
    if ch.isalpha():
        return 'L'
    if ch.isdigit():
        return 'D'
    return 'S'


def parseStructure(pw):
    # Splits a password into runs of the same character class.
    # 'Password1!' -> ((('L', 8), ('D', 1), ('S', 1)), ['Password', '1', '!'])
    if not pw:
        return tuple(), []

    segments = []
    pieces = []
    runClass = charClass(pw[0])
    runStart = 0

    for i in range(1, len(pw)):
        c = charClass(pw[i])
        if c != runClass:
            segments.append((runClass, i - runStart))
            pieces.append(pw[runStart:i])
            runClass = c
            runStart = i

    segments.append((runClass, len(pw) - runStart))
    pieces.append(pw[runStart:])
    return tuple(segments), pieces


def hashPassword(pw, scheme='md5'):
    data = pw.encode('utf-8', errors='surrogatepass')
    if scheme == 'md5':
        return hashlib.md5(data).hexdigest()
    if scheme == 'sha1':
        return hashlib.sha1(data).hexdigest()
    if scheme == 'sha256':
        return hashlib.sha256(data).hexdigest()
    raise ValueError(f'unknown hash scheme: {scheme}')


def buildHashIndex(passwords, scheme='md5'):
    # hash -> plaintext. This is our "stolen hash file".
    index = {}
    for pw in passwords:
        index.setdefault(hashPassword(pw, scheme), pw)
    return index


def readPasswords(path, limit=None):
    # Reads one password per line. The leak files have some weird bytes in
    # them so surrogateescape keeps them from crashing the read.
    # RockYou is already sorted most common first, which the baseline uses.
    count = 0
    with open(path, 'r', encoding='utf-8', errors='surrogateescape') as f:
        for line in f:
            pw = line.rstrip('\n').rstrip('\r')
            if not pw:
                continue
            yield pw
            count += 1
            if limit is not None and count >= limit:
                return


def loadUnique(path, limit=None):
    # Same as readPasswords but drops duplicates (keeps the order).
    seen = set()
    passwords = []
    for pw in readPasswords(path, limit):
        if pw not in seen:
            seen.add(pw)
            passwords.append(pw)
    return passwords


def defaultDataPaths(root):
    raw = os.path.join(root, 'data', 'raw')
    return {
        'train': os.path.join(raw, 'rockyou.txt'),
        'phpbb': os.path.join(raw, 'phpbb.txt'),
        'myspace': os.path.join(raw, 'myspace.txt'),
    }
