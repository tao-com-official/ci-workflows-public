// Did claude-code-action fail before the model did anything? A throttled or briefly unavailable
// token ends the run within a second or so: the result is is_error:true with no model usage. That
// is worth one retry. A failure after the model ran (the turn cap, a timeout) is not: a retry
// would spend the same again and most likely fail the same way.
//
// Which token the retry uses: the primary OAuth token again, unless this attempt ran on the primary,
// was refused for a reason another account's token can get past (secondTokenReason: a rate, usage or
// spend limit, a refused credential, or a run that stopped before Claude said why) and a second token
// was passed. Only then does the retry switch to CLAUDE_CODE_OAUTH_TOKEN_2, at once. Any other instant
// failure (a 500, an outage) keeps its token and its wait; a failure after the model ran is never
// retried.
//
// node instant-failure.mjs <step outcome> <execution file> [<token used: primary|secondary> <second token passed: true|false>]
// Appends retry=true|false (and, with the last two arguments, credential=primary|secondary) to
// $GITHUB_OUTPUT and prints why. Never reads or prints a token.
import { appendFileSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

/** Longest run, in ms, that still counts as instant. */
export const INSTANT_MS = 60_000;

/**
 * Why the run is worth a retry, or null when it isn't.
 * @param {string} outcome the step's outcome (success, failure, skipped)
 * @param {string | null} text the execution file's contents, or null when there is none
 */
export function instantFailure(outcome, text) {
  if (outcome !== 'failure') return null;
  if (!text || !text.trim()) return 'the action failed before writing an execution log';
  let log;
  try {
    log = JSON.parse(text);
  } catch {
    return null;
  }
  if (!Array.isArray(log)) return null;
  const result = log.filter((m) => m?.type === 'result').at(-1);
  // A run that crashed after the model took turns already cost something: no retry.
  if (!result) return log.some((m) => m?.type === 'assistant') ? null : 'the action failed before Claude returned a result';
  if (result.is_error !== true) return null;
  const usage = result.modelUsage;
  const used = usage && typeof usage === 'object' && Object.keys(usage).length > 0;
  if (used || (result.num_turns ?? 0) > 1) return null;
  if (typeof result.duration_ms === 'number' && result.duration_ms > INSTANT_MS) return null;
  return `is_error after ${result.duration_ms ?? '?'} ms with no model usage`;
}

// The SDK's error codes for a refused request that another account's token can get past: a limit
// on this account (LIMIT_CODES), or this account's credential itself (ACCOUNT_CODES).
const LIMIT_CODES = new Set(['rate_limit', 'billing_error', 'overloaded']);
const ACCOUNT_CODES = new Set(['authentication_failed', 'oauth_org_not_allowed', 'account_on_hold']);
const LIMIT_STATUS = [429, 529];
const ACCOUNT_STATUS = [401, 403];
// What the CLI prints for a limit (an API 429 or 529, the org's spend limit, a plan's usage limit).
const LIMIT_TEXT =
  /\b(?:429|529)\b|rate[ _-]?limit|spend(?:ing)? (?:cap|limit)|usage limit|hit your (?:\w+ )?limit|out of (?:extra )?usage|credit balance is too low|overloaded/i;

function parseLog(text) {
  try {
    const log = JSON.parse(text ?? '');
    return Array.isArray(log) ? log : null;
  } catch {
    return null;
  }
}

// Why the failed run was refused by a rate, usage or spend limit, or null. Read only for an instant
// failure, when the model never ran, so every message is the CLI's own. The reason is a constant
// phrase: none of the log's text or values is echoed.
export function limitError(text) {
  const log = parseLog(text);
  if (!log) return null;
  for (const m of log) {
    if (!m || typeof m !== 'object') continue;
    if (m.type === 'rate_limit_event' && m.rate_limit_info?.status === 'rejected') return 'a rate limit rejected the request';
    if (m.type === 'assistant' && LIMIT_CODES.has(m.error)) return 'the API refused the request on a limit';
    if (m.type === 'system' && m.subtype === 'api_retry' && (LIMIT_CODES.has(m.error) || LIMIT_STATUS.includes(m.error_status)))
      return 'the API refused the request on a limit';
    if (m.type === 'result' && LIMIT_STATUS.includes(m.api_error_status)) return 'the API refused the request on a limit';
  }
  const texts = [];
  for (const m of log) {
    if (m?.type === 'result') {
      if (typeof m.result === 'string') texts.push(m.result);
      if (Array.isArray(m.errors)) texts.push(...m.errors.filter((e) => typeof e === 'string'));
    }
    if (m?.type === 'assistant' && Array.isArray(m.message?.content)) {
      for (const c of m.message.content) if (typeof c?.text === 'string') texts.push(c.text);
    }
  }
  return texts.some((t) => LIMIT_TEXT.test(t)) ? 'the error names a rate, usage or spend limit' : null;
}

// Why the failed run was refused because of the token's own account (revoked or invalid, an org
// that doesn't allow it, an account on hold), or null.
export function accountError(text) {
  const log = parseLog(text);
  if (!log) return null;
  for (const m of log) {
    if (!m || typeof m !== 'object') continue;
    if (m.type === 'assistant' && ACCOUNT_CODES.has(m.error)) return 'the API refused the credential';
    if (m.type === 'system' && m.subtype === 'api_retry' && (ACCOUNT_CODES.has(m.error) || ACCOUNT_STATUS.includes(m.error_status)))
      return 'the API refused the credential';
    if (m.type === 'result' && ACCOUNT_STATUS.includes(m.api_error_status)) return 'the API refused the credential';
  }
  return null;
}

// Why an instant failure moves to the second token, or null (a 500 or an outage stays on the token
// it ran on). A run that stopped before Claude returned anything can't say why: a bad credential
// can't be ruled out, so it moves too, as it always did.
export function secondTokenReason(text) {
  const limit = limitError(text);
  if (limit) return limit;
  const account = accountError(text);
  if (account) return account;
  const log = parseLog(text);
  if (!text || !text.trim() || (log && !log.some((m) => m?.type === 'result' || m?.type === 'assistant'))) return 'the run stopped before Claude returned a result';
  return null;
}

/**
 * Whether to run another attempt, and on which token.
 * @param {string} outcome the step's outcome
 * @param {string | null} text the execution file's contents
 * @param {'primary' | 'secondary'} used the token the failed attempt ran on
 * @param {boolean} hasSecond whether CLAUDE_CODE_OAUTH_TOKEN_2 was passed
 * @returns {{ retry: boolean, credential: 'primary' | 'secondary', switched: boolean, why: string | null, limit: string | null }}
 */
export function nextAttempt(outcome, text, used, hasSecond) {
  const why = instantFailure(outcome, text);
  if (!why) return { retry: false, credential: used, switched: false, why, limit: null };
  const limit = secondTokenReason(text);
  if (limit && used === 'primary' && hasSecond) return { retry: true, credential: 'secondary', switched: true, why, limit };
  return { retry: true, credential: used, switched: false, why, limit };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const [outcome, file, used, second] = process.argv.slice(2);
  let text = null;
  try {
    text = file ? readFileSync(file, 'utf8') : null;
  } catch {
    text = null;
  }
  const credential = used === 'secondary' ? 'secondary' : 'primary';
  const next = nextAttempt(outcome, text, credential, second === 'true');
  if (!next.retry) console.log(`No retry (step outcome: ${outcome}).`);
  else if (next.switched)
    console.log(
      `::notice title=AI review on the second token::The primary OAuth token (CLAUDE_CODE_OAUTH_TOKEN) failed instantly: ${next.limit}. Retrying now with CLAUDE_CODE_OAUTH_TOKEN_2.`,
    );
  else console.log(`Claude failed instantly (${next.why}${next.limit ? `; ${next.limit}` : ''}); retrying on the same token after a wait.`);
  let out = `retry=${next.retry ? 'true' : 'false'}\n`;
  if (used !== undefined) out += `credential=${next.credential}\n`;
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, out);
}
