set shell := ["bash", "-euo", "pipefail", "-c"]
export PYTHONDONTWRITEBYTECODE := "1"

_default:
    @just --list

test:
    python3 -m unittest discover -s tests -t .

validate: test
    uvx ruff check .
    uvx ruff format --check .
    uvx mypy --strict kraai_gate.py

build:
    @echo "nothing to build: the action runs the script as it is" >&2; exit 1

integration:
    @echo "no integration tests: try the action against a real organization by hand" >&2; exit 1

deploy:
    @echo "nothing to deploy: a release is a tag, made by hand" >&2; exit 1

dependencies action="check":
    @echo "no dependencies"
