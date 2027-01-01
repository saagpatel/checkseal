.PHONY: check verify-examples

check:
	@command -v uv >/dev/null || { echo "Install uv 0.13.9 or newer." >&2; exit 127; }
	@command -v node >/dev/null || { echo "Install Node.js 26." >&2; exit 127; }
	@UV_CACHE_DIR="$(CURDIR)/.uv-cache" uv sync --locked --all-extras
	@UV_CACHE_DIR="$(CURDIR)/.uv-cache" uv run --no-sync ruff check src tests
	@UV_CACHE_DIR="$(CURDIR)/.uv-cache" uv run --no-sync ruff format --check src tests
	@UV_CACHE_DIR="$(CURDIR)/.uv-cache" uv run --no-sync mypy --strict src
	@tmp=$$(mktemp -d .pytest-tmp.XXXXXX); trap 'rm -rf "$$tmp"' EXIT; UV_CACHE_DIR="$(CURDIR)/.uv-cache" uv run --no-sync pytest -q --basetemp="$$tmp"
	@PATH="$(CURDIR)/.venv/bin:$$PATH" node --test js/
	@UV_CACHE_DIR="$(CURDIR)/.uv-cache" uv build
	@tmp=$$(mktemp -d .checkseal-smoke.XXXXXX); trap 'rm -rf "$$tmp"' EXIT; UV_CACHE_DIR="$(CURDIR)/.uv-cache" uv venv "$$tmp/venv"; UV_CACHE_DIR="$(CURDIR)/.uv-cache" uv pip install --python "$$tmp/venv/bin/python" dist/*.whl; "$$tmp/venv/bin/checkseal" --help >/dev/null

verify-examples:
	@command -v uv >/dev/null || { echo "Install uv 0.13.9 or newer." >&2; exit 127; }
	@UV_CACHE_DIR="$(CURDIR)/.uv-cache" uv sync --locked --all-extras
	@UV_CACHE_DIR="$(CURDIR)/.uv-cache" uv run --no-sync python examples/verify_all.py
