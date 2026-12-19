#!/usr/bin/env bash
# A pull request's diff, for the AI reviews.
#
#   GH_TOKEN=… REPO=owner/name pr-diff.sh <pr number> <out file>
#
# Run it in the PR's checkout (the reviews check out refs/pull/<n>/head with no history). It asks GitHub's diff
# API first. When the API refuses the PR as too large (HTTP 406 too_large: over 20,000 lines) it
# builds the diff with git: the live tip of the PR's base branch and the PR head are fetched without file contents
# (--filter=blob:none), deepened until they have a merge base, and `git diff base...head` is written to the file,
# the same change the API describes. The fetch and the diff run in a bare repository of their own: the checkout
# stays as it was (a blobless fetch would make it a partial clone, so the reviews' base-branch fetch after this
# would bring no file contents), and no .gitattributes of the PR's can hide a change from the diff. A local diff
# over PR_DIFF_MAX_BYTES (default 50 MB; the review reads at most 400 KB of it) is too big to review: the file is
# left empty and the result says so, for the workflow to fail with the reason. Any other API failure fails the
# script, as it did before.
#
# PR_DIFF_INFO (a file, optional) gets `key=value` lines for $GITHUB_OUTPUT: diff_source (api or local),
# diff_too_large (true or false) and, for a local diff, diff_bytes and diff_limit.
# PR_DIFF_REMOTE (default origin) is the remote the local build fetches from; PR_DIFF_RETRY_S (default 1) scales the
# 5 s and 15 s waits between tries of a GitHub 5xx. No token goes to a log: git gets it as a one-command header.
set -euo pipefail

pr=${1:?usage: pr-diff.sh <pr number> <out file>}
out=${2:?usage: pr-diff.sh <pr number> <out file>}
: "${REPO:?REPO is the owner/name of the repository}"
: "${GH_TOKEN:?GH_TOKEN is needed to read the pull request}"
[[ "$pr" =~ ^[0-9]+$ ]] || { echo "::error::'$pr' isn't a pull request number."; exit 1; }
max=${PR_DIFF_MAX_BYTES:-50000000}
[[ "$max" =~ ^[0-9]+$ ]] || { echo "::error::PR_DIFF_MAX_BYTES must be a whole number of bytes."; exit 1; }
remote=${PR_DIFF_REMOTE:-origin}
scale=${PR_DIFF_RETRY_S:-1}
info=${PR_DIFF_INFO:-/dev/null}
: > "$info"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# gh, retried on a GitHub 5xx or a timeout (3 tries, 5 s then 15 s apart); a 4xx, or the last failure, fails.
# Output goes to $work/gh.out and $work/gh.err, and only a finished call releases them.
gh_try() {
  local delay rc
  for delay in 5 15 0; do
    rc=0
    gh "$@" > "$work/gh.out" 2> "$work/gh.err" || rc=$?
    if [ "$rc" -eq 0 ] || [ "$delay" -eq 0 ] || grep -qE 'HTTP 4[0-9]{2}' "$work/gh.err" \
       || ! grep -qE 'HTTP 5[0-9]{2}|[Tt]ime[d ]*out|connection reset|unexpected EOF|deadline exceeded' "$work/gh.err"; then break; fi
    echo "::warning::gh $1 hit a transient GitHub error ($(head -n 1 "$work/gh.err")); retrying in ${delay}s." >&2
    sleep "$((delay * scale))"
  done
  return "$rc"
}

# What `gh pr diff` says when the diff is over the API's limit (HTTP 406, "diff exceeded the maximum number of lines").
TOO_LARGE='HTTP 406|too_large|maximum number of lines|diff exceeded|diff is too large'

if gh_try pr diff "$pr" -R "$REPO"; then
  cp "$work/gh.out" "$out"
  printf 'diff_source=api\ndiff_too_large=false\n' >> "$info"
  exit 0
fi
if ! grep -qE "$TOO_LARGE" "$work/gh.err"; then
  cat "$work/gh.err" >&2
  exit 1
fi
reason=$(head -n 1 "$work/gh.err")
echo "::notice title=PR diff built with git::GitHub's diff API refuses PR #$pr as too large ($reason). Building the diff with git from the live base branch and the PR head."

gh_try api "repos/$REPO/pulls/$pr" --jq .base.ref || { cat "$work/gh.err" >&2; echo "::error title=PR diff::Couldn't read PR #$pr's base branch. Re-run this job."; exit 1; }
base_ref=$(cat "$work/gh.out")
[ -n "$base_ref" ] || { echo "::error title=PR diff::PR #$pr has no base branch in the API's answer. Re-run this job."; exit 1; }

# The checkout keeps no credentials (the AI step can read .git/config), so the token goes in one command's config
# only, as the reviews' own base-branch fetch does. It also lets git fetch the file contents the diff needs.
auth=$(printf 'x-access-token:%s' "$GH_TOKEN" | base64 | tr -d '\n')
repo="$work/repo.git"
git init -q --bare "$repo"
git --git-dir="$repo" remote add origin "$(git remote get-url "$remote" 2>/dev/null || echo "$remote")"
gitx() { git -c "http.https://github.com/.extraheader=AUTHORIZATION: basic $auth" --git-dir="$repo" "$@"; }

BASE=refs/pr-diff/base
HEAD_REF=refs/pr-diff/head
# refs/heads/, never the bare name: a tag with the branch's name is never the base.
refspecs=("+refs/heads/$base_ref:$BASE" "+refs/pull/$pr/head:$HEAD_REF")
found=false
for depth in 200 2000 20000; do
  gitx fetch --no-tags --quiet --filter=blob:none --depth="$depth" origin "${refspecs[@]}" \
    || { echo "::error title=PR diff::Couldn't fetch the base branch $base_ref and PR #$pr's head to build the diff. Re-run this job."; exit 1; }
  if gitx merge-base "$BASE" "$HEAD_REF" > /dev/null 2>&1; then found=true; break; fi
done
if [ "$found" != true ]; then
  # Still no common ancestor within 20,000 commits: take the whole history (without file contents).
  if gitx rev-parse --is-shallow-repository | grep -qx true; then
    gitx fetch --no-tags --quiet --filter=blob:none --unshallow origin "${refspecs[@]}" || true
  fi
  if gitx merge-base "$BASE" "$HEAD_REF" > /dev/null 2>&1; then found=true; fi
fi
[ "$found" = true ] || { echo "::error title=PR diff::PR #$pr's head and its base branch $base_ref share no history, so there is no diff to build."; exit 1; }

# base...head: from the merge base, so what the base gained since the PR branched isn't the PR's change.
gitx diff --no-ext-diff --no-textconv --no-color --find-renames "$BASE...$HEAD_REF" > "$out" \
  || { echo "::error title=PR diff::git couldn't build the diff of PR #$pr. Re-run this job."; exit 1; }

bytes=$(wc -c < "$out" | tr -d ' ')
lines=$(wc -l < "$out" | tr -d ' ')
echo "Built the diff of PR #$pr with git (base $(gitx rev-parse "$BASE"), head $(gitx rev-parse "$HEAD_REF")): $lines lines, $bytes bytes (limit $max)."
{ printf 'diff_source=local\ndiff_bytes=%s\ndiff_limit=%s\n' "$bytes" "$max"; } >> "$info"
if [ "$bytes" -gt "$max" ]; then
  : > "$out"
  echo 'diff_too_large=true' >> "$info"
else
  echo 'diff_too_large=false' >> "$info"
fi
