#!/usr/bin/env bash
#
# Publish this repository to GitHub.
#
# Idempotent: it creates the public repository through the GitHub API only if it
# does not already exist, then pushes the main branch. The access token is read
# once from a file, used for a single push via a one-shot HTTP auth header, and
# never written into the git remote URL, .git/config, or anywhere on disk.
#
# Usage:
#   scripts/publish.sh
#
# Requirements:
#   - curl and git on PATH
#   - a GitHub token in ~/.config/gh_push_token (mode 600) with repo scope
#
set -euo pipefail

OWNER="EdgeF-4"
REPO="mcp-gateway"
BRANCH="main"
DESCRIPTION="A self-hostable control plane that adds auth, policy, rate limiting, and audit logging in front of Model Context Protocol servers."
TOKEN_FILE="${HOME}/.config/gh_push_token"

die() { echo "publish: $*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || die "curl is required"
command -v git  >/dev/null 2>&1 || die "git is required"
[ -f "${TOKEN_FILE}" ] || die "token file not found at ${TOKEN_FILE}"

# Run from the repository root regardless of where the script is called from.
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}"
[ -d .git ] || die "not a git repository: ${repo_root}"
git rev-parse --verify "${BRANCH}" >/dev/null 2>&1 || die "branch '${BRANCH}' does not exist"

# Read the token into a local variable. It is never printed.
TOKEN="$(cat "${TOKEN_FILE}")"
[ -n "${TOKEN}" ] || die "token file is empty"

api() {
  # Helper that calls the GitHub API and prints only the HTTP status code.
  local method="$1" url="$2" data="${3:-}"
  if [ -n "${data}" ]; then
    curl -s -o /dev/null -w '%{http_code}' -X "${method}" \
      -H "Authorization: Bearer ${TOKEN}" \
      -H "Accept: application/vnd.github+json" \
      -H "X-GitHub-Api-Version: 2022-11-28" \
      "${url}" -d "${data}"
  else
    curl -s -o /dev/null -w '%{http_code}' -X "${method}" \
      -H "Authorization: Bearer ${TOKEN}" \
      -H "Accept: application/vnd.github+json" \
      -H "X-GitHub-Api-Version: 2022-11-28" \
      "${url}"
  fi
}

echo "publish: checking whether ${OWNER}/${REPO} exists..."
status="$(api GET "https://api.github.com/repos/${OWNER}/${REPO}")"

if [ "${status}" = "404" ]; then
  echo "publish: creating public repository ${OWNER}/${REPO}..."
  payload="$(printf '{"name":"%s","description":"%s","private":false,"has_issues":true}' \
    "${REPO}" "${DESCRIPTION}")"
  create_status="$(api POST "https://api.github.com/user/repos" "${payload}")"
  case "${create_status}" in
    201) echo "publish: repository created." ;;
    *) die "repository creation failed with HTTP ${create_status}" ;;
  esac
elif [ "${status}" = "200" ]; then
  echo "publish: repository already exists, skipping creation."
else
  die "unexpected HTTP ${status} while checking the repository"
fi

echo "publish: pushing ${BRANCH}..."
# The token is supplied through a one-shot per-command HTTP header. The remote
# URL carries no credentials and nothing is persisted to the git config.
git -c "http.extraHeader=Authorization: Bearer ${TOKEN}" \
  push "https://github.com/${OWNER}/${REPO}.git" "${BRANCH}:${BRANCH}"

unset TOKEN
echo "publish: done. https://github.com/${OWNER}/${REPO}"
