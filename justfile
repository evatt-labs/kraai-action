set shell := ["bash", "-euo", "pipefail", "-c"]
export PYTHONDONTWRITEBYTECODE := "1"

_default:
    @just --list

test:
    python3 -m unittest discover -s tests -t .

validate: test
    uvx ruff@0.17.7 check .
    uvx ruff@0.17.7 format --check .
    uvx mypy@2.5.0 --strict kraai_gate.py

build:
    @echo "nothing to build: the action runs the script as it is" >&2; exit 1

# Runs the gate where nothing answers: it must say so and exit 2, never pass.
integration:
    code=0; \
    KRAAI_API_URL=https://127.0.0.1:9 KRAAI_TOKEN=not-a-token \
    KRAAI_ORG_ID=00000000-0000-0000-0000-000000000000 \
    python3 -I kraai_gate.py || code=$?; \
    test "$code" = 2

# Secrets in the repository, and mistakes in the workflow and the action.
scan:
    trivy fs --quiet --scanners secret --exit-code 1 .
    uvx zizmor@1.33.1 --offline .

deploy:
    @echo "nothing to deploy: a release is a tag, made by hand" >&2; exit 1

dependencies action="check":
    @echo "no dependencies"
