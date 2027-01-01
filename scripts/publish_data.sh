#!/usr/bin/env bash
# Commit refreshed public data to main (NK-1151). Used by the scheduled refresh workflows.
# Usage: publish_data.sh "<commit message>" <path>...
set -euo pipefail

message="$1"
shift
git config user.name "kaaval-data-bot"
git config user.email "kaaval-data-bot@users.noreply.github.com"
git add -A -- "$@"
if git diff --cached --quiet; then
  echo "No changes to publish."
  exit 0
fi
git commit -q -m "$message"
# Another push may land first. Rebase onto it and retry; never force.
for attempt in 1 2 3; do
  if git push origin HEAD:main; then
    echo "Published."
    exit 0
  fi
  echo "Push attempt $attempt failed; rebasing."
  git pull --rebase origin main
done
echo "::error::Could not push to main. Check the deploy key and the branch rule bypass."
exit 1
