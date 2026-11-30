// Whether a PR is Dependabot's, and whether the checks that stand in for the AI reviews passed its head. The shared
// code and security reviews never call Claude on a Dependabot PR (owner decision of 29 Nov 2026: Dependabot PRs used up
// both Claude orgs' monthly spend); they pass or fail on this alone. Everything is read through the API, never from
// `github.actor`, which changes on a label, a comment or a re-run.
// - A Dependabot PR is one GitHub says Dependabot opened, by login or by user id. Either keeps the model off; a pass
//   needs both.
// - Every pass needs every commit authored by Dependabot (id and login), committed by GitHub (web-flow) and verified:
//   a person can push to a Dependabot branch, author a commit as Dependabot, or sign one with their own key.
// - Private repos (the default): the newest `Dependabot review` status on the head, set by GitHub Actions, must be
//   success, and that is never trusted alone (any workflow with statuses: write can set it). The pass comes from the
//   Dependabot review's own runs: a `dependabot-review-<pr>` result artifact for this head from a schedule or
//   workflow_dispatch run of the repo's Dependabot review caller (`review_workflow`) on the default branch, in this
//   repo. LOW (state success) passes. Otherwise it passes only when the latest acceptance outcome in the Accept job
//   log of such a workflow_dispatch run, started after the first result for this head, is "<repo>#<pr>: accepted by"
//   (a later "acceptance withdrawn" takes it back). Anything it can't establish fails closed.
// - Repos with no Dependabot review (the public SDKs, whose export can't call the private dependabot-review.yml;
//   owner decision of 29 Nov 2026): the caller names `fallback_approvers` (team slugs, e.g. devops), and the status is
//   ignored. A Dependabot PR passes only when both hold for its current head: a current approval (the latest review of
//   a person, not a bot, not the author, is APPROVED on the head commit) by a member of those teams (read with the CI
//   reader app's token; unreadable: nobody), and a clean `dependencies` (osv) scan (the
//   `funds-safety-verdict-dependencies-<head>` artifact of a pull_request run of the scans caller file in this repo
//   for the head, stamped with this PR and its base, blocks nothing). An approval or a finished scan starts no run:
//   re-run the job.
// Fails closed: a PR it can't read fails the step, so neither the model nor a pass follows.
import { execFileSync } from 'node:child_process';
import { appendFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';

export const DEPENDABOT_ID = 49699333;
export const DEPENDABOT_LOGIN = 'dependabot[bot]';
export const REVIEW_CONTEXT = 'Dependabot review';

/** Whether GitHub says Dependabot opened this PR: its login or its user id. */
export function isDependabot(pr) {
  return pr?.user?.login === DEPENDABOT_LOGIN || pr?.user?.id === DEPENDABOT_ID;
}

/** The Dependabot review's verdict from the commit's statuses (newest first, as the API lists them):
 * 'success', 'failure', 'error', 'pending' or 'none'. Only a status GitHub Actions set counts. */
export function reviewState(statuses, context = REVIEW_CONTEXT) {
  const mine = (Array.isArray(statuses) ? statuses : []).filter((st) => st?.context === context && st?.creator?.login === 'github-actions[bot]');
  return mine.length ? String(mine[0].state) : 'none';
}

const NO_AI = "the AI reviews don't run on Dependabot PRs";

/** Why the PR's commits aren't all Dependabot's own, or null: authored by Dependabot (id and login), committed by
 * GitHub (web-flow) and verified, every one. */
export function commitsProblem(commits) {
  if (!Array.isArray(commits) || commits.length === 0) return 'no commits read';
  if (commits.length >= 250) return 'too many commits to judge';
  for (const c of commits) {
    const sha = String(c?.sha ?? '').slice(0, 7);
    if (c?.author?.id !== DEPENDABOT_ID || c?.author?.login !== DEPENDABOT_LOGIN) return `commit ${sha} isn't authored by Dependabot`;
    if (c?.committer?.login !== 'web-flow') return `commit ${sha} wasn't committed by GitHub (web-flow)`;
    if (c?.commit?.verification?.verified !== true) return `commit ${sha} isn't verified`;
  }
  return null;
}

/** Why a run isn't one of the repo's Dependabot review runs (the caller `file` on the default branch, in this repo,
 * on one of `events`), or null. */
export function reviewRunProblem(run, { file, defaultBranch, events }) {
  if (!run) return 'no run';
  if (!(run.path === file || String(run.path ?? '').startsWith(`${file}@`))) return `run ${run.id} is ${run.path}, not ${file}`;
  if (run.repository?.id == null || run.repository.id !== run.head_repository?.id) return `run ${run.id} isn't of this repo`;
  if (!events.includes(run.event)) return `run ${run.id} is a ${run.event} run`;
  if (run.head_branch !== defaultBranch) return `run ${run.id} ran on ${run.head_branch}, not ${defaultBranch}`;
  if (!/^[0-9a-f]{40}$/.test(String(run.head_sha))) return `run ${run.id} names no commit`;
  return null;
}

/** Whether `compare/<default branch head sha>...<sha>` (base...head) says the run's commit is on the default branch:
 * the commit is an ancestor of, or equal to, the branch's head, so the comparison is `behind` or `identical`. `ahead`
 * or `diverged` (a tag named like the branch, a PR head) is not. Anything else is no answer: it throws, and the whole
 * check fails closed. */
export function onDefaultBranch(compare) {
  if (['behind', 'identical'].includes(compare?.status)) return true;
  if (['ahead', 'diverged'].includes(compare?.status)) return false;
  throw new Error(`the comparison answered ${JSON.stringify(compare?.status ?? null)}`);
}

/** The last acceptance outcome for this PR in an Accept job's log: 'accepted', 'withdrawn' or null. */
export function acceptanceFromLog(log, { repo, pr }) {
  const esc = `${repo}#${pr}`.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`(?:^|\\s)${esc}: (accepted by (\\S+)|acceptance withdrawn)\\s*$`, 'gm');
  let last = null;
  for (const m of String(log ?? '').matchAll(re)) last = m[2] ? { outcome: 'accepted', by: m[2] } : { outcome: 'withdrawn' };
  return last;
}

/** Whether the Dependabot review's own runs pass the head. `results`: [{ at, run, result }] (result.json of genuine
 * review runs for this head); `acceptances`: [{ at, run, outcome, by }] from genuine Accept jobs started after the
 * first result, any order. → { ok, why } */
export function provenanceVerdict({ results, acceptances, head, file, pr, incomplete = false }) {
  const sha = String(head).slice(0, 7);
  const rerun = `run the Dependabot review for this PR (Run workflow: pr=${pr}) and this check runs again`;
  if (!results.length) return { ok: false, why: `Dependabot PR: no result of the Dependabot review of ${sha} from a run of ${file} on the default branch (they are kept 14 days), so its status isn't trusted; ${rerun}; ${NO_AI}` };
  const newest = [...results].sort((a, b) => Date.parse(b.at) - Date.parse(a.at))[0];
  if (newest.result.risk === 'LOW' && newest.result.state === 'success') return { ok: true, why: `Dependabot PR: the Dependabot review (run ${newest.run}) rated ${sha} LOW` };
  const last = [...acceptances].sort((a, b) => Date.parse(b.at) - Date.parse(a.at))[0];
  if (last?.outcome === 'accepted') return { ok: true, why: `Dependabot PR: the Dependabot review rated ${sha} ${newest.result.risk} and ${last.by} accepted it (run ${last.run})` };
  return { ok: false, why: `Dependabot PR: the Dependabot review rated ${sha} ${newest.result.risk ?? '?'} and no accept run of ${file} ${last ? 'stands (the acceptance was withdrawn)' : incomplete ? 'was found among the runs searched (too many runs since its review: accept it again)' : 'accepted it'}. Waiting for a devops member to accept it (Dependabot review, Run workflow: action=accept, pr=${pr}, sha=${sha}); ${NO_AI}` };
}

/** { dependabot, pass, state, why } for the PR and its head's statuses. */
export function verdict({ pr, statuses }) {
  if (!isDependabot(pr)) return { dependabot: false, pass: false, state: 'n/a', why: `opened by ${pr?.user?.login ?? 'unknown'}, not Dependabot` };
  const sha = String(pr?.head?.sha ?? '').slice(0, 7) || '?';
  if (pr.user.login !== DEPENDABOT_LOGIN || pr.user.id !== DEPENDABOT_ID) {
    return { dependabot: true, pass: false, state: 'n/a', why: `Dependabot PR: its author (${pr.user.login ?? '?'}, id ${pr.user.id ?? '?'}) isn't Dependabot by both login and id, so nothing stands in for the review; ${NO_AI}` };
  }
  const state = reviewState(statuses);
  const why = {
    success: `Dependabot PR: the '${REVIEW_CONTEXT}' status is success on ${sha} (LOW, or a devops member accepted it)`,
    failure: `Dependabot PR: the '${REVIEW_CONTEXT}' on ${sha} needs a decision (MED or HIGH). Waiting for a devops member to accept it (Dependabot review, Run workflow: action=accept, pr=${pr.number ?? 'N'}, sha=${sha}); ${NO_AI}`,
    pending: `Dependabot PR: the '${REVIEW_CONTEXT}' holds ${sha} as too new; it re-checks itself and this check runs again then; ${NO_AI}`,
    error: `Dependabot PR: the '${REVIEW_CONTEXT}' of ${sha} didn't finish; re-run it (Dependabot review, Run workflow: pr=${pr.number ?? 'N'}); ${NO_AI}`,
    none: `Dependabot PR: waiting for the Dependabot review of ${sha} (it runs daily; Run workflow with pr=${pr.number ?? 'N'} runs it now, and it re-runs this check); ${NO_AI}`,
  }[state] ?? `Dependabot PR: the '${REVIEW_CONTEXT}' status on ${sha} is '${state}'; ${NO_AI}`;
  return { dependabot: true, pass: state === 'success', state, why };
}

/** The logins whose latest review (APPROVED, CHANGES_REQUESTED or DISMISSED) approves `head`: people only, never an
 * author. The risk gate's rule (countApprovals). */
export function currentApprovals(reviews, head, authors = []) {
  const excluded = new Set(authors.map((a) => String(a).toLowerCase()));
  const latest = new Map();
  const sorted = [...(Array.isArray(reviews) ? reviews : [])].sort((a, b) => Date.parse(a?.submitted_at || 0) - Date.parse(b?.submitted_at || 0));
  for (const r of sorted) {
    if (!r?.user?.login || !['APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'].includes(r.state)) continue;
    latest.set(r.user.login.toLowerCase(), r);
  }
  return [...latest.values()]
    .filter((r) => r.state === 'APPROVED' && r.commit_id === head)
    .filter((r) => r.user.type === 'User' && !/\[bot\]$/i.test(r.user.login) && !excluded.has(r.user.login.toLowerCase()))
    .map((r) => r.user.login);
}

/** Whether a `dependencies` verdict (security-scans' funds-safety-verdict.json) is a clean scan of this head, PR and
 * base. → { ok, why } */
export function dependenciesClean(v, { head, pr, baseSha }) {
  const sha = String(head).slice(0, 7);
  if (!v || typeof v !== 'object') return { ok: false, why: `no dependencies (osv) scan result for ${sha} yet` };
  if (v.check !== 'dependencies' || v.sha !== head) return { ok: false, why: `the dependencies scan result isn't for ${sha}` };
  if (v.pr !== pr || v.base_sha !== baseSha) return { ok: false, why: `the dependencies scan result of ${sha} is for another PR or base` };
  if (!Array.isArray(v.blocking)) return { ok: false, why: `the dependencies scan result of ${sha} lists no findings` };
  if (v.blocking.length) return { ok: false, why: `the dependencies scan of ${sha} blocks ${v.blocking.length} finding(s): ${v.blocking.slice(0, 3).map((b) => String(b?.rule ?? '?')).join(', ')}` };
  return { ok: true, why: `the dependencies scan of ${sha} is clean` };
}

/** The fallback for a Dependabot PR with no passed Dependabot review: { pass, why }. `approvers` are the team slugs,
 * `teams` maps a slug to a Set of lowercased logins (null: unreadable), `approvals` from currentApprovals, `deps` from
 * dependenciesClean (null: not looked for). */
export function fallbackVerdict({ approvers, teams, approvals, deps, head }) {
  const sha = String(head).slice(0, 7);
  const who = approvers.join(' or ');
  const tail = `approve ${sha} as a member of ${who} once its dependencies scan is clean, then re-run this job; ${NO_AI}`;
  const named = approvals.filter((l) => approvers.some((t) => teams[t]?.has(l.toLowerCase())));
  if (!named.length) {
    const unreadable = approvers.filter((t) => !teams[t]);
    const why = unreadable.length ? `the team(s) ${unreadable.join(', ')} can't be read (no CI reader app token?), so nobody's approval counts` : approvals.length ? `no approval of ${sha} from a member of ${who} (approved by ${approvals.join(', ')})` : `no approval of ${sha} from a member of ${who}`;
    return { pass: false, why: `Dependabot PR (no Dependabot review here): ${why}. To pass: ${tail}` };
  }
  if (!deps?.ok) return { pass: false, why: `Dependabot PR (no Dependabot review here): ${deps?.why ?? `no dependencies scan result for ${sha}`}. To pass: ${tail}` };
  return { pass: true, why: `Dependabot PR: ${deps.why} and ${named.join(', ')} (${who}) approved it` };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** GET, paginated, retried on a 5xx, a 429 or a network error: 3 tries, 5s then 15s apart. */
async function gh(path, token = process.env.GH_TOKEN, firstPage = 1) {
  const api = process.env.GITHUB_API_URL || 'https://api.github.com';
  const out = [];
  for (let page = firstPage; page <= firstPage + 29; page += 1) {
    const sep = path.includes('?') ? '&' : '?';
    const url = `${api}/${path}${sep}per_page=100&page=${page}`;
    let res;
    for (const wait of [5000, 15000, 0]) {
      try {
        res = await fetch(url, { headers: { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' } });
        if (res.ok || (res.status < 500 && res.status !== 429)) break;
      } catch (e) {
        if (!wait) throw e;
      }
      if (wait) await sleep(Number(process.env.RETRY_SCALE ?? 1) * wait);
    }
    if (!res.ok) throw new Error(`GET ${path}: HTTP ${res.status}`);
    const body = await res.json();
    if (!Array.isArray(body)) return body;
    out.push(...body);
    if (body.length < 100) break;
  }
  return out;
}

/** A text body (a job's log), following GitHub's redirect. */
async function ghText(path) {
  const api = process.env.GITHUB_API_URL || 'https://api.github.com';
  const res = await fetch(`${api}/${path}`, { headers: { authorization: `Bearer ${process.env.GH_TOKEN}`, accept: 'application/vnd.github+json' } });
  if (!res.ok) throw new Error(`GET ${path}: HTTP ${res.status}`);
  return res.text();
}

/** Whether a run is one of the repo's Dependabot review runs, its commit on the default branch included. The
 * comparison's base is the branch head's SHA (`branchSha`), never the branch name, which a tag of the same name could
 * shadow. An error reading it (after retries) throws: a run it can't judge, such as the newest withdrawal, must not be
 * skipped in favour of an older acceptance. */
async function genuineRun(run, { repo, file, defaultBranch, branchSha, events }, seen) {
  const problem = reviewRunProblem(run, { file, defaultBranch, events });
  if (problem) return problem;
  if (!seen.has(run.head_sha)) {
    let compare;
    try {
      compare = await gh(`repos/${repo}/compare/${branchSha}...${run.head_sha}`);
    } catch (e) {
      throw new Error(`can't tell whether run ${run.id}'s commit ${run.head_sha.slice(0, 7)} is on ${defaultBranch} (${e.message})`);
    }
    seen.set(run.head_sha, onDefaultBranch(compare));
  }
  return seen.get(run.head_sha) ? null : `run ${run.id}'s commit ${run.head_sha.slice(0, 7)} is not on ${defaultBranch}`;
}

// Bounds on the search for an acceptance: dispatch runs listed (pages of 100) and Accept jobs looked up.
const RUN_PAGES = 10;
const JOB_LOOKUPS = 300;

/** Whether the Dependabot review's own runs pass this head: see provenanceVerdict. */
async function reviewProvenance({ repo, pr, file }) {
  const head = pr.head.sha;
  const defaultBranch = (await gh(`repos/${repo}`)).default_branch;
  // The branch's head, read once: comparisons are made against this SHA, never the name.
  const branchSha = (await gh(`repos/${repo}/branches/${encodeURIComponent(defaultBranch)}`))?.commit?.sha;
  if (!/^[0-9a-f]{40}$/.test(String(branchSha))) throw new Error(`no head commit for the default branch ${defaultBranch}`);
  const seen = new Map();
  const name = `dependabot-review-${pr.number}`;
  const arts = ((await gh(`repos/${repo}/actions/artifacts?name=${encodeURIComponent(name)}`)).artifacts || []).filter((a) => !a.expired && a.workflow_run?.id).slice(0, 20);
  const results = [];
  for (const a of arts) {
    const run = await gh(`repos/${repo}/actions/runs/${a.workflow_run.id}`);
    const problem = await genuineRun(run, { repo, file, defaultBranch, branchSha, events: ['schedule', 'workflow_dispatch'] }, seen);
    if (problem) {
      console.log(`Artifact ${name} ${a.id} ignored: ${problem}.`);
      continue;
    }
    const result = await artifactJson(a.id, 'result.json');
    if (result?.head !== head || result?.pr !== pr.number || result?.repo !== repo) continue;
    results.push({ at: a.created_at || run.created_at, run: run.id, result });
  }
  const acceptances = [];
  let incomplete = false;
  if (results.length && !results.some((r) => r.result.risk === 'LOW' && r.result.state === 'success')) {
    const first = Math.min(...results.map((r) => Date.parse(r.at)));
    // Dispatch runs of the caller file on the default branch, newest first, back to the first result for this head.
    const runs = [];
    let more = true;
    for (let page = 1; page <= RUN_PAGES && more; page += 1) {
      const batch = (await gh(`repos/${repo}/actions/workflows/${encodeURIComponent(file.split('/').pop())}/runs?event=workflow_dispatch&branch=${encodeURIComponent(defaultBranch)}`, undefined, page)).workflow_runs || [];
      runs.push(...batch);
      more = batch.length === 100 && batch.every((r) => Date.parse(r.created_at) > first);
      if (more && page === RUN_PAGES) incomplete = true;
    }
    const candidates = runs
      .filter((r) => r.status === 'completed' && Date.parse(r.created_at) > first && !reviewRunProblem(r, { file, defaultBranch, events: ['workflow_dispatch'] }))
      .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
    // Newest first: the first run whose successful Accept job printed an outcome for this PR decides.
    let lookups = 0;
    for (const r of candidates) {
      if (lookups >= JOB_LOOKUPS) {
        incomplete = true;
        break;
      }
      lookups += 1;
      const job = ((await gh(`repos/${repo}/actions/runs/${r.id}/jobs`)).jobs || []).find((j) => (j.name === 'Accept' || String(j.name).endsWith(' / Accept')) && j.conclusion === 'success');
      if (!job) continue;
      const problem = await genuineRun(r, { repo, file, defaultBranch, branchSha, events: ['workflow_dispatch'] }, seen);
      if (problem) {
        console.log(`Accept run ${r.id} ignored: ${problem}.`);
        continue;
      }
      const found = acceptanceFromLog(await ghText(`repos/${repo}/actions/jobs/${job.id}/logs`), { repo, pr: pr.number });
      if (found) {
        acceptances.push({ at: r.created_at, run: r.id, ...found });
        break;
      }
    }
  }
  return provenanceVerdict({ results, acceptances, head, file, pr: pr.number, incomplete });
}

/** One JSON file out of an artifact's zip (the runner has unzip). */
async function artifactJson(id, file) {
  const api = process.env.GITHUB_API_URL || 'https://api.github.com';
  const res = await fetch(`${api}/repos/${process.env.REPO}/actions/artifacts/${id}/zip`, { headers: { authorization: `Bearer ${process.env.GH_TOKEN}`, accept: 'application/vnd.github+json' } });
  if (!res.ok) throw new Error(`artifact ${id}: HTTP ${res.status}`);
  const dir = mkdtempSync(join(tmpdir(), 'dependabot-only-'));
  try {
    writeFileSync(join(dir, 'a.zip'), Buffer.from(await res.arrayBuffer()));
    return JSON.parse(execFileSync('unzip', ['-p', join(dir, 'a.zip'), file], { encoding: 'utf8' }));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** The newest `dependencies` verdict for the head from a pull_request run of the scans caller file in this repo. */
async function dependenciesVerdict({ repo, pr, file }) {
  const head = pr.head.sha;
  const runs = ((await gh(`repos/${repo}/actions/workflows/${encodeURIComponent(file.split('/').pop())}/runs?head_sha=${head}&event=pull_request`)).workflow_runs || [])
    .filter((r) => r.conclusion !== 'skipped' && r.event === 'pull_request' && r.head_sha === head && (r.path === file || String(r.path).startsWith(`${file}@`)) && r.repository?.id != null && r.repository.id === r.head_repository?.id)
    .sort((a, b) => Date.parse(b.created_at || 0) - Date.parse(a.created_at || 0));
  let first = null;
  for (const r of runs.slice(0, 10)) {
    const name = `funds-safety-verdict-dependencies-${head}`;
    const art = ((await gh(`repos/${repo}/actions/runs/${r.id}/artifacts?name=${encodeURIComponent(name)}`)).artifacts || []).find((a) => !a.expired);
    if (!art) continue;
    const d = dependenciesClean(await artifactJson(art.id, 'funds-safety-verdict.json'), { head, pr: pr.number, baseSha: pr.base?.sha });
    if (d.ok) return d;
    first ??= d;
  }
  return first ?? dependenciesClean(null, { head });
}

async function fallback({ repo, pr, approvers }) {
  const head = pr.head.sha;
  const approvals = currentApprovals(await gh(`repos/${repo}/pulls/${pr.number}/reviews`), head, [pr.user.login]);
  const teams = {};
  const org = repo.split('/')[0];
  for (const slug of approvers) {
    try {
      if (!process.env.TEAM_TOKEN) throw new Error('no token');
      teams[slug] = new Set((await gh(`orgs/${org}/teams/${encodeURIComponent(slug)}/members`, process.env.TEAM_TOKEN)).map((m) => String(m.login).toLowerCase()));
    } catch (e) {
      console.log(`Can't read team ${slug}: ${e.message}.`);
      teams[slug] = null;
    }
  }
  let deps = null;
  if (approvals.some((l) => approvers.some((t) => teams[t]?.has(l.toLowerCase())))) {
    const waitSeconds = Number(process.env.VERDICT_WAIT_SECONDS ?? 300);
    for (let waited = 0; ; waited += 15) {
      deps = await dependenciesVerdict({ repo, pr, file: process.env.SCANS_WORKFLOW || '.github/workflows/security-scans.yml' });
      if (deps.ok || !/yet$/.test(deps.why) || waited >= waitSeconds) break;
      await sleep(15_000);
    }
  }
  return fallbackVerdict({ approvers, teams, approvals, deps, head });
}

async function main() {
  const { REPO, PR, GITHUB_OUTPUT } = process.env;
  let result;
  try {
    if (!/^\d+$/.test(String(PR))) throw new Error(`bad PR number '${PR}'`);
    const pr = await gh(`repos/${REPO}/pulls/${PR}`);
    if (!/^[0-9a-f]{40}$/.test(String(pr?.head?.sha))) throw new Error('no head commit');
    const approvers = String(process.env.FALLBACK_APPROVERS || '').split(',').map((t) => t.trim()).filter(Boolean);
    result = { ...verdict({ pr, statuses: [] }), head: pr.head.sha };
    if (result.dependabot && result.state !== 'n/a') {
      const sha = pr.head.sha.slice(0, 7);
      const problem = commitsProblem(await gh(`repos/${REPO}/pulls/${PR}/commits`));
      if (problem) {
        result = { ...result, pass: false, state: 'commits', why: `Dependabot PR: ${problem}, so no review stands in for ${sha}. Comment \`@dependabot rebase\` (or \`@dependabot recreate\`) so Dependabot rebuilds the branch with its own commits, and open a separate PR for any change of your own; ${NO_AI}` };
      } else if (approvers.length) {
        // No Dependabot review here: its status, whoever set it, counts for nothing.
        result = { ...result, state: 'fallback', ...(await fallback({ repo: REPO, pr, approvers })) };
      } else {
        result = { ...verdict({ pr, statuses: await gh(`repos/${REPO}/commits/${pr.head.sha}/statuses`) }), head: pr.head.sha };
        if (result.pass) {
          const p = await reviewProvenance({ repo: REPO, pr, file: process.env.REVIEW_WORKFLOW || '.github/workflows/dependabot-review.yml' });
          result = { ...result, pass: p.ok, why: p.why };
        }
      }
    }
  } catch (e) {
    console.log(`::error title=Couldn't decide the Dependabot PR check::${e.message}. Nothing runs until it can: re-run this job.`);
    process.exitCode = 1;
    return;
  }
  console.log(`${result.dependabot ? 'Dependabot PR' : 'Not a Dependabot PR'}: ${result.why}.`);
  if (GITHUB_OUTPUT) {
    appendFileSync(GITHUB_OUTPUT, `dependabot=${result.dependabot}\npass=${result.pass}\nstate=${result.state}\nhead_sha=${result.head}\nwhy=${result.why.replace(/[\r\n]+/g, ' ')}\n`);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) await main();
