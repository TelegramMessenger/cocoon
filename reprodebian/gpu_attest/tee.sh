#!/bin/bash
set -e

DIR="$(dirname "$(readlink -f "$0")")"
cd "$DIR"

exec pipenv run python -u ./gpu_attest.py "$@"
