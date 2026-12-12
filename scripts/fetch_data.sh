#!/usr/bin/env bash
# Downloads the password lists from SecLists (public, already leaked lists).
# They're too big for the repo so they're in .gitignore.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/data/raw"
mkdir -p "$DIR"; cd "$DIR"
BASE="https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Leaked-Databases"

echo "Downloading RockYou (train) ..."
curl -fsSL -o rockyou.txt.tar.gz "$BASE/rockyou.txt.tar.gz"
tar xzf rockyou.txt.tar.gz
echo "Downloading phpBB (test) ..."
curl -fsSL -o phpbb.txt "$BASE/phpbb.txt"
echo "Downloading MySpace (test backup) ..."
curl -fsSL -o myspace.txt "$BASE/myspace.txt"

echo "Done. Line counts:"
wc -l rockyou.txt phpbb.txt myspace.txt
