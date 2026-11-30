#!/usr/bin/env bash
# public-words-baseline: prints the exact id of main before the change being checked, for the commit check's
# PUBLIC_WORDS_MAIN (see ci/public_words.py). A push (EVENT=push): main's previous tip, BEFORE. A pull request
# into any branch (EVENT=pull_request): main as fetched, by its exact ref, never a name a tag could match.
# Exits 1 and prints nothing when there is no such id.
#   EVENT=<event> BEFORE=<id> bash ci/public-words-baseline.sh [<repo root>]
set -euo pipefail
root=${1:-.}
case ${EVENT:-} in
  pull_request) id=$(git -C "$root" show-ref --verify --hash refs/remotes/origin/main 2>/dev/null) || exit 1 ;;
  push) id=${BEFORE:-} ;;
  *) exit 1 ;;
esac
[[ $id =~ ^[0-9a-f]{40}$ ]] || exit 1
printf '%s\n' "$id"
