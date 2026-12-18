#!/bin/sh
# No AI model or coding agent is a contributor: refuse one as author, committer,
# or in a trailer or generated-with line. The rest of a message is prose and is
# not read.
# Usage: scripts/check-authors.sh <range>|--all|--message-file <file>
# --message-file checks a commit being made: its message and the current
# author and committer. Exit 1 on a finding, 2 on a usage or git error.
set -eu
# Accented letters are letters, so they do not end a word.
export LC_ALL=C.UTF-8

# The one list of names, lower case, matched as whole words.
names='claude|anthropic|codex|openai|chatgpt|gpt|grok|xai|x\.ai|copilot|gemini|cursor|devin|aider'
word="(^|[^[:alnum:]])($names)([^[:alnum:]]|\$)"
# Trailers (Some-thing-by:), generated-with lines and agent session trailers.
line="^[^[:alpha:]]*([a-z]+(-[a-z]+)*-by[[:space:]]*:|(co[- ]?authored|generated|assisted)[- ](with|by)|($names)-session[[:space:]]*:)"

usage() {
  echo "usage: scripts/check-authors.sh <range>|--all|--message-file <file>" >&2
  exit 2
}

lower() { printf '%s\n' "$1" | tr '[:upper:]' '[:lower:]'; }

# True when the lower-case text names a model, an agent or a bot but dependabot.
names_ai() {
  printf '%s\n' "$1" |
    sed -E 's/(^|[^[:alnum:]-])dependabot\[bot\]/\1/g' |
    grep -qE "$word|\[bot\]"
}

found=0
report() {
  echo "$1: $2 names an AI model or coding agent" >&2
  found=1
}

# check <label> <author> <committer> <message>
check() {
  if names_ai "$(lower "$2")"; then report "$1" author; fi
  if names_ai "$(lower "$3")"; then report "$1" committer; fi
  if names_ai "$(lower "$4" | grep -E "$line" || true)"; then
    report "$1" "a trailer or generated-with line"
  fi
}

case ${1-} in
  --message-file)
    [ $# -eq 2 ] && [ -r "$2" ] || usage
    # Drop what git drops: the diff below the scissors line and the comments.
    message=$(sed '/^. -* >8 -*$/,$d' "$2" | git stripspace --strip-comments)
    author=$(git var GIT_AUTHOR_IDENT) || exit 2
    committer=$(git var GIT_COMMITTER_IDENT) || exit 2
    check "commit message" "$author" "$committer" "$message"
    ;;
  --all | [!-]*)
    [ $# -eq 1 ] || usage
    commits=$(git rev-list "$1" --) || exit 2
    for commit in $commits; do
      author=$(git log -1 --format='%an <%ae>' "$commit")
      committer=$(git log -1 --format='%cn <%ce>' "$commit")
      message=$(git log -1 --format=%B "$commit")
      check "$commit" "$author" "$committer" "$message"
    done
    ;;
  *) usage ;;
esac
exit "$found"
