#!/bin/sh
# Blocks secrets, personal details and captured traffic. Findings are redacted: they name the file, never the value.
#   scan.sh staged            what is about to be committed (pre-commit)
#   scan.sh message <file>    a commit message (commit-msg)
#   scan.sh all               every file and the whole history (pre-push and CI)
set -eu
cd "$(git rev-parse --show-toplevel)"
fail() { echo "BLOCKED: $1" >&2; exit 1; }
command -v gitleaks >/dev/null || fail "gitleaks is not installed (brew install gitleaks)."
leaks() { gitleaks "$@" --config .gitleaks.toml --redact --no-banner --log-level error --verbose; }

# Words that may not even be named in a public repo: they live on the maintainer's machine only.
terms=$(mktemp); trap 'rm -f "$terms"' EXIT
grep -v '^#' "$HOME/.config/netcreep/private-terms.txt" 2>/dev/null | grep -E '.{4,}' > "$terms" || true
private() { [ -s "$terms" ] && LC_ALL=C grep -aqiFf "$terms"; }

# .env.example is the documented template and the only .env file allowed.
names() {
  grep -vE '(^|/)\.env\.example$' |
  grep -iE '(^|/)(CLAUDE(\.local)?\.md|AGENTS\.md|\.claude|\.env[^/]*|secret_key|[^/]*\.(env|pem|key|p12|sqlite3?|db|pcap|pcapng|cap|pyc|log)(-[a-z]+)?)(/|$)'
}

case "${1:-all}" in
staged)
  case "$(git var GIT_AUTHOR_IDENT)" in *@users.noreply.github.com\>*) ;; *) fail "commit with your GitHub noreply address (git config user.email)." ;; esac
  if git diff --cached --name-only --diff-filter=d | names; then fail "the files above must stay out of the repo."; fi
  if git diff --cached --text -U0 | grep -a '^+' | private; then fail "the change contains one of your private terms."; fi
  leaks git --staged || fail "secret or personal detail in the change (listed above)." ;;
message)
  if private < "$2"; then fail "the commit message contains one of your private terms."; fi
  leaks stdin < "$2" || fail "secret or personal detail in the commit message." ;;
all)
  if git log --all --format= --name-only --diff-filter=AR | sort -u | names; then fail "the files above are in the history."; fi
  if git log --all -p --text --format='%an %ae %cn %ce %B' | private; then fail "the history contains one of your private terms."; fi
  git log --all --format=%B | leaks stdin || fail "secret or personal detail in a commit message."
  leaks git --log-opts=--all || fail "secret or personal detail in the history (listed above)." ;;
*) fail "usage: scan.sh staged | message <file> | all" ;;
esac
