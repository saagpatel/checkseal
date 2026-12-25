#!/usr/bin/env bash
# Installs checkseal for the seal workflows. Their job may sign in the name of this repository, so
# it runs only what uv.lock names, checked by hash: the signing packages, and the build tool, which
# stays in an environment of its own. Later steps find the result as `python`.
set -euo pipefail

uv export --locked --extra sign --extra keyless --no-emit-project --quiet \
  --output-file "$RUNNER_TEMP/requirements.txt"
uv export --locked --extra dev --no-emit-project --quiet --output-file "$RUNNER_TEMP/build-constraints.txt"
uv build --wheel --build-constraints "$RUNNER_TEMP/build-constraints.txt" --require-hashes \
  --no-create-gitignore --out-dir "$RUNNER_TEMP/dist"
uv venv --quiet "$RUNNER_TEMP/venv"
# --no-build: a source package would run build code that the lock file does not cover.
# --no-config: with hashes, uv refuses the open version limit in pyproject.toml. The lock file
# already follows it.
uv pip install --quiet --no-config --python "$RUNNER_TEMP/venv/bin/python" --require-hashes --no-build \
  --requirements "$RUNNER_TEMP/requirements.txt"
uv pip install --quiet --python "$RUNNER_TEMP/venv/bin/python" --no-deps "$RUNNER_TEMP"/dist/*.whl
echo "$RUNNER_TEMP/venv/bin" >> "$GITHUB_PATH"
