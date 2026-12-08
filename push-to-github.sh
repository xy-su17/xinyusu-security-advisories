#!/usr/bin/env bash
# Push this private advisory repository to GitHub and freeze the immutable tag.
#
# Prerequisites:
#   1. A GitHub Personal Access Token with "repo" scope.
#   2. Your GitHub username.
#
# Usage (from Git Bash, run from this repository directory):
#   GITHUB_USER=<your-username> GITHUB_TOKEN=<your-token> ./push-to-github.sh
#
# The token is used only for the API call and is never stored in the repo.

set -euo pipefail

: "${GITHUB_USER:?set GITHUB_USER to your GitHub username}"
: "${GITHUB_TOKEN:?set GITHUB_TOKEN to a PAT with repo scope}"

REPO_NAME="xinyusu-security-advisories"

# 1. Create the remote repository as PRIVATE (coordinated disclosure).
curl -sS -X POST \
  -H "Authorization: Bearer ${GITHUB_TOKEN}" \
  -H "Accept: application/vnd.github+json" \
  https://api.github.com/user/repos \
  -d "{\"name\":\"${REPO_NAME}\",\"private\":true,\"description\":\"Coordinated vulnerability advisories and reproducers\"}" \
  | grep -E '"(full_name|private|message)"' || true

# 2. Attach the remote (idempotent) and push with tag.
if ! git remote get-url origin >/dev/null 2>&1; then
  git remote add origin "https://${GITHUB_USER}:${GITHUB_TOKEN}@github.com/${GITHUB_USER}/${REPO_NAME}.git"
else
  git remote set-url origin "https://${GITHUB_USER}:${GITHUB_TOKEN}@github.com/${GITHUB_USER}/${REPO_NAME}.git"
fi

git push -u origin HEAD:main
git push origin initial-advisories-v1

# 3. Remove the token from the stored remote URL.
git remote set-url origin "https://github.com/${GITHUB_USER}/${REPO_NAME}.git"

echo "Pushed https://github.com/${GITHUB_USER}/${REPO_NAME} (private)"
echo "Immutable reference: https://github.com/${GITHUB_USER}/${REPO_NAME}/tree/initial-advisories-v1"
