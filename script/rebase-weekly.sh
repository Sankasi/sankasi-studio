#!/bin/sh
# BL10465: weekly rebase of Sankasi Studio onto upstream ArtCraft.
#
# The `vendor` branch tracks storytold/artcraft exactly (no Sankasi
# changes). `main` carries our rebrand and licence work on top of it.
# This script fetches upstream, fast-forwards `vendor`, rebases
# `main` onto `vendor`, and pushes both. Run weekly (see
# .github/workflows/weekly-rebase.yml) or by hand:
#
#   script/rebase-weekly.sh
#
# On a rebase conflict it stops, leaves the repo mid-rebase, and exits
# non-zero so the conflict can be resolved by hand; nothing is pushed
# until the rebase is clean.
set -eu

UPSTREAM_URL="https://github.com/storytold/artcraft.git"

git remote get-url upstream >/dev/null 2>&1 || git remote add upstream "$UPSTREAM_URL"
git fetch upstream --prune
git fetch origin --prune

# vendor must stay an exact copy of upstream: fast-forward only.
git checkout vendor
git merge --ff-only upstream/main || {
  echo "rebase-weekly: vendor is not a fast-forward of upstream/main" >&2
  echo "rebase-weekly: vendor was probably edited by hand; reset it first" >&2
  exit 1
}

# Rebase our Sankasi commits onto the fresh vendor.
git checkout main
if ! git rebase vendor; then
  echo "rebase-weekly: rebase conflict on main; resolve, then git rebase --continue" >&2
  exit 1
fi

git push origin vendor main
echo "rebase-weekly: vendor and main pushed"
