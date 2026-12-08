#!/bin/sh
# Every check, locally and in CI:
#   ruff, bandit   lint and security lint of the code
#   tests          the unit tests on the lowest and the newest supported Python
#   gitleaks       no secret in the history nor in the uncommitted changes
#   private words  no word of a list kept OUTSIDE the repository (names, addresses, domains of one installation):
#                  SBOM_ENRICH_FORBIDDEN_WORDS, default ~/.config/veltrix/forbidden-words, one fixed string per line,
#                  case-insensitive. Skipped, with a notice, when the list is missing.
set -eu
cd "$(dirname "$0")/.."
GITLEAKS_IMAGE=ghcr.io/gitleaks/gitleaks:v8.30.1
uvx --quiet ruff check .
uvx --quiet bandit -q -r sbom_enrich -s B310,B404,B603,B607
for py in 3.11 3.14; do
  uv run --quiet --no-project --python "$py" python -I -m unittest discover -s tests -t .
done
docker run --rm -v "$PWD:/repo:ro" "$GITLEAKS_IMAGE" git /repo --no-banner --redact --log-level warn
docker run --rm -v "$PWD:/repo:ro" "$GITLEAKS_IMAGE" git /repo --pre-commit --no-banner --redact --log-level warn

words="${SBOM_ENRICH_FORBIDDEN_WORDS:-$HOME/.config/veltrix/forbidden-words}"
if [ -r "$words" ]; then
  if git ls-files -z --cached --others --exclude-standard | xargs -0 grep -I -n -i -F -f "$words" --; then
    echo "private words found (list: $words)" >&2
    exit 1
  fi
else
  echo "notice: no private word list at $words, check skipped"
fi
