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

die() {
  echo "publish: $1" >&2
  echo "Next: $2" >&2
  exit 1
}

[ -n "${HOME:-}" ] || die \
  "HOME is not set, so the token file cannot be located" \
  "set HOME to the account that owns .config/gh_push_token, then rerun scripts/publish.sh"
TOKEN_FILE="${HOME}/.config/gh_push_token"

command -v curl >/dev/null 2>&1 || die \
  "curl is required" \
  "install curl with the package manager for this operating system, then rerun scripts/publish.sh"
command -v git >/dev/null 2>&1 || die \
  "git is required" \
  "install Git with the package manager for this operating system, then rerun scripts/publish.sh"
[ -f "${TOKEN_FILE}" ] || die \
  "token file not found at ${TOKEN_FILE}" \
  "create the owner-managed token file with mode 600, then rerun scripts/publish.sh"
[ -r "${TOKEN_FILE}" ] || die \
  "token file is not readable at ${TOKEN_FILE}" \
  "grant only the owner read access to the token file, keep mode 600, then rerun scripts/publish.sh"

# Run from the repository root regardless of where the script is called from.
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}"
[ -d .git ] || die \
  "not a git repository: ${repo_root}" \
  "restore the .git directory or run this helper from a complete clone, then rerun scripts/publish.sh"
git rev-parse --verify "${BRANCH}" >/dev/null 2>&1 || die \
  "branch '${BRANCH}' does not exist" \
  "create or restore branch '${BRANCH}', verify it with 'git branch --list ${BRANCH}', then rerun scripts/publish.sh"

# Read the token into a local variable. It is never printed.
if ! TOKEN="$(<"${TOKEN_FILE}")"; then
  die \
    "token file could not be read at ${TOKEN_FILE}" \
    "restore owner read access, keep mode 600, then rerun scripts/publish.sh"
fi
[ -n "${TOKEN}" ] || die \
  "token file is empty" \
  "write the owner-managed token to ${TOKEN_FILE}, keep mode 600, then rerun scripts/publish.sh"

api() {
  # Helper that calls the GitHub API and prints only the HTTP status code.
  local method="$1" url="$2" data="${3:-}"
  local status
  if [ -n "${data}" ]; then
    if ! status="$(curl --silent --show-error \
      -o /dev/null -w '%{http_code}' -X "${method}" \
      -H "Authorization: Bearer ${TOKEN}" \
      -H "Accept: application/vnd.github+json" \
      -H "X-GitHub-Api-Version: 2022-11-28" \
      "${url}" -d "${data}")"; then
      die \
        "repository API request failed for ${method} ${url}" \
        "check connectivity, token scope, and the API status, then rerun scripts/publish.sh"
    fi
  else
    if ! status="$(curl --silent --show-error \
      -o /dev/null -w '%{http_code}' -X "${method}" \
      -H "Authorization: Bearer ${TOKEN}" \
      -H "Accept: application/vnd.github+json" \
      -H "X-GitHub-Api-Version: 2022-11-28" \
      "${url}")"; then
      die \
        "repository API request failed for ${method} ${url}" \
        "check connectivity, token scope, and the API status, then rerun scripts/publish.sh"
    fi
  fi
  printf '%s' "${status}"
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
    *) die \
      "repository creation failed with HTTP ${create_status}" \
      "check whether the token can create repositories and whether the name is available, then rerun scripts/publish.sh" ;;
  esac
elif [ "${status}" = "200" ]; then
  echo "publish: repository already exists, skipping creation."
else
  die \
    "unexpected HTTP ${status} while checking the repository" \
    "check the API status and token scope, confirm ${OWNER}/${REPO}, then rerun scripts/publish.sh"
fi

echo "publish: pushing ${BRANCH}..."
# The token is supplied through a one-shot per-command HTTP header. The remote
# URL carries no credentials and nothing is persisted to the git config.
if ! git -c "http.extraHeader=Authorization: Bearer ${TOKEN}" \
  push "https://github.com/${OWNER}/${REPO}.git" "${BRANCH}:${BRANCH}"; then
  die \
    "git push failed for ${OWNER}/${REPO} branch ${BRANCH}" \
    "correct the raw Git authentication, connectivity, or branch-policy error above, then rerun scripts/publish.sh"
fi

unset TOKEN
echo "publish: done. https://github.com/${OWNER}/${REPO}"
