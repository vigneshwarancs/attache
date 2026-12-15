#!/usr/bin/env bash
# End-to-end demo in a throwaway directory. Touches nothing outside it.
#   ./scripts/demo.sh [path/to/attache]
set -euo pipefail

BIN=$(cd "$(dirname "${1:-./bin/attache}")" && pwd)/$(basename "${1:-./bin/attache}")
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

printf 'demo passphrase, not a real one\n' > .passphrase
export ATTACHE_PASSPHRASE_FILE="$WORK/.passphrase"

run() {
  printf '\n$ attache'
  for a in "$@"; do
    if [[ $a == *" "* ]]; then printf " '%s'" "$a"; else printf ' %s' "$a"; fi
  done
  printf '\n'
  "$BIN" "$@" || true
}

run init --state-dir ./state
"$BIN" vault set dob 1994-03-02 >/dev/null
"$BIN" vault set country IN >/dev/null
"$BIN" vault set salary 1500000 >/dev/null
"$BIN" vault set licensed_driver true >/dev/null

run ask --as airline-xyz 'age >= 18' --nonce flight-7731 --out answer.json
run ask --as car-rental 'age >= 18'
run ask --as airline-xyz 'country in [IN, US, GB, DE]'
run ask --as airline-xyz 'country in [IN, US]'
run ask --as airline-xyz 'dob == 1994-03-02'
run ask --as recruiter-bot 'salary between 1200000 and 1800000'
run ask --as recruiter-bot 'salary between 1400000 and 1600000'
run probe --attr dob --value 1994-03-02 --no-audit
run probe --attr dob --value 1994-03-02
run budget
run log tail
run verify
run verify-answer answer.json
