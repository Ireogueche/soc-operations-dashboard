#!/usr/bin/env bash
# Convenience runner: activates venv, installs pytest if needed, runs tests.
set -euo pipefail
cd "$(dirname "$0")/.."
source backend/.venv/bin/activate
python -m pip install -q pytest httpx
python -m pytest -q tests/
