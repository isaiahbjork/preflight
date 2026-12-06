#!/usr/bin/env bash
# Fetches VAmPI (github.com/erev0s/VAmPI, MIT license), a deliberately vulnerable API for testing tools,
# at a pinned commit into .vampi/src, and installs it into .vampi/venv. Nothing here runs it.
set -euo pipefail

COMMIT=f16052dce83f05847133ec98f01c5193a41de7d8
REPO=${VAMPI_REPO:-https://github.com/erev0s/VAmPI}
PYTHON=${PYTHON:-python3}
cd "$(dirname "$0")/.."

if [ ! -d .vampi/src/.git ]; then
  git clone --quiet "$REPO" .vampi/src
fi
git -C .vampi/src fetch --quiet origin "$COMMIT" 2>/dev/null || true
git -C .vampi/src -c advice.detachedHead=false checkout --quiet "$COMMIT"

if [ ! -x .vampi/venv/bin/python ]; then
  "$PYTHON" -m venv .vampi/venv
fi
# VAmPI pins Flask 2.2, which needs a Werkzeug from the same year.
.vampi/venv/bin/pip install --quiet --disable-pip-version-check -r .vampi/src/requirements.txt "werkzeug==2.2.3"
echo "VAmPI $COMMIT ready in .vampi/"
