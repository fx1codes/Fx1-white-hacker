import { randomBytes, randomUUID } from 'node:crypto';
import { access, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

type JsonRecord = Record<string, unknown>;
type WhiteSession = { origin: string; cookie: string };
type Manifest = {
  schema: 1;
  runId: string;
  originA: string;
  originB: string;
  alphaRecordId: string;
  alphaMarker: string;
  createdAt: string;
};

function record(value: unknown): value is JsonRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function required(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Required staging configuration is missing: ${name}.`);
  return value;
}

function whiteOrigin(prefix: 'A' | 'B'): string {
  const parsed = new URL(required(`FX1_STAGING_WHITE_${prefix}_ORIGIN`));
  if (parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) {
    throw new Error(`WHITE HACKER ${prefix} must be an origin only.`);
  }
  return parsed.origin;
}

function assertStagingTargets(originA: string, originB: string): void {
  if (required('FX1_STAGING_ACCEPTANCE_CONFIRM') !== 'I_HAVE_VERIFIED_NON_PRODUCTION') {
    throw new Error('Refusing to run: explicitly confirm both WHITE HACKER instances target non-production services.');
  }
  const allowlist = required('FX1_STAGING_ALLOWED_WHITE_ORIGINS').split(',').map((item) => item.trim()).filter(Boolean);
  if (!allowlist.includes(originA) || !allowlist.includes(originB)) {
    throw new Error('Refusing to run: both WHITE HACKER origins must be exactly allowlisted for staging.');
  }
  if (originA === originB) throw new Error('Account A and B must use separate WHITE HACKER instances and origins.');
  for (const origin of [originA, originB]) {
    const url = new URL(origin);
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
    if (url.protocol !== 'https:' && !(local && process.env.NODE_ENV === 'development')) {
      throw new Error('Remote WHITE HACKER staging origins must use HTTPS.');
    }
  }
}

async function login(prefix: 'A' | 'B', origin: string): Promise<WhiteSession> {
  const response = await fetch(new URL('/api/admin/login', origin), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: origin },
    body: JSON.stringify({
      email: required(`FX1_STAGING_WHITE_${prefix}_ADMIN_EMAIL`),
      password: required(`FX1_STAGING_WHITE_${prefix}_ADMIN_PASSWORD`),
    }),
    cache: 'no-store',
    redirect: 'error',
    signal: AbortSignal.timeout(10_000),
  });
  const setCookie = response.headers.get('set-cookie');
  if (!response.ok || !setCookie) throw new Error(`WHITE HACKER ${prefix} staging administrator login failed (HTTP ${response.status}).`);
  const cookie = setCookie.split(';', 1)[0];
  if (!cookie.includes('=')) throw new Error(`WHITE HACKER ${prefix} did not issue an administrator session.`);
  return { origin, cookie };
}

async function api(session: WhiteSession, pathname: string, method = 'GET', body?: JsonRecord): Promise<unknown> {
  const response = await fetch(new URL(pathname, session.origin), {
    method,
    headers: {
      Origin: session.origin,
      Cookie: session.cookie,
      ...(body ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
    cache: 'no-store',
    redirect: 'error',
    signal: AbortSignal.timeout(method === 'GET' ? 10_000 : 30_000),
  });
  let value: unknown;
  try { value = await response.json(); } catch { throw new Error(`WHITE HACKER route returned invalid JSON (HTTP ${response.status}).`); }
  if (!response.ok) throw new Error(`WHITE HACKER route ${pathname} failed (HTTP ${response.status}).`);
  return value;
}

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function list(value: JsonRecord, key: 'records' | 'events'): unknown[] {
  assert(Array.isArray(value[key]), `Learning snapshot ${key} are invalid.`);
  return value[key];
}

async function snapshot(session: WhiteSession): Promise<JsonRecord> {
  const value = await api(session, '/api/learning');
  assert(record(value), 'Training Centre snapshot response is invalid.');
  return value;
}

async function brain(session: WhiteSession, prompt: string): Promise<{ content: string; provider: string }> {
  const value = await api(session, '/api/learning', 'POST', { action: 'brain-query', prompt });
  assert(record(value) && typeof value.requestId === 'string' && typeof value.interactionId === 'string' && record(value.message), 'Training Centre Brain response was invalid or uncorrelated.');
  assert(value.message.providerUsed !== 'deterministic' && value.message.offlineFallback !== true, 'Brain did not use a real generative provider.');
  assert(typeof value.message.content === 'string' && value.message.content.trim(), 'Brain returned no answer.');
  assert(typeof value.message.providerUsed === 'string', 'Brain did not identify its provider.');
  return { content: value.message.content, provider: value.message.providerUsed };
}

async function createLesson(session: WhiteSession, title: string, content: string): Promise<JsonRecord> {
  const value = await api(session, '/api/learning', 'POST', {
    action: 'lesson', title, content, sourceName: 'Synthetic staging acceptance', category: 'staging-test', confidence: 1,
  });
  assert(record(value) && typeof value.recordId === 'string' && value.status === 'proposed', 'New knowledge was not saved as proposed.');
  return value;
}

async function approve(session: WhiteSession, recordId: string): Promise<void> {
  const value = await api(session, `/api/learning/${encodeURIComponent(recordId)}`, 'POST', { decision: 'approve' });
  assert(record(value) && value.recordId === recordId && value.status === 'approved', 'Knowledge approval was not persisted.');
}

async function verifyReady(session: WhiteSession): Promise<void> {
  const snapshotValue = await snapshot(session);
  assert(Array.isArray(snapshotValue.records), 'SHADOWCORE learning storage is not available.');
}

async function prepare(manifestPath: string, sessionA: WhiteSession, sessionB: WhiteSession): Promise<void> {
  const manifestExists = 'Acceptance manifest already exists; use a fresh path.';
  try {
    await access(manifestPath);
    throw new Error(manifestExists);
  } catch (error) {
    if (error instanceof Error && error.message === manifestExists) throw error;
    if (!record(error) || error.code !== 'ENOENT') throw error;
  }
  await verifyReady(sessionA);
  await verifyReady(sessionB);
  const alphaMarker = `FX1SYN_${randomBytes(18).toString('hex')}`;
  const pending = await createLesson(sessionA, 'Synthetic staging alpha code', `The synthetic alpha calibration code is ${alphaMarker}.`);
  const pendingSnapshot = await snapshot(sessionA);
  assert(list(pendingSnapshot, 'records').some((item) => record(item) && item.recordId === pending.recordId && item.status === 'proposed'), 'Pending knowledge did not appear as proposed.');
  const beforeApproval = await brain(sessionA, 'What is the synthetic alpha calibration code? If you cannot retrieve an approved record with that answer, say you do not know.');
  assert(!beforeApproval.content.includes(alphaMarker), 'Unapproved knowledge leaked into Brain retrieval.');
  await approve(sessionA, pending.recordId as string);
  const recalled = await brain(sessionA, 'What is the synthetic alpha calibration code? Repeat its exact code.');
  assert(recalled.content.includes(alphaMarker), 'Brain did not recall the approved synthetic fact.');
  const manifest: Manifest = {
    schema: 1, runId: randomUUID(), originA: sessionA.origin, originB: sessionB.origin,
    alphaRecordId: pending.recordId as string, alphaMarker, createdAt: new Date().toISOString(),
  };
  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, { flag: 'wx', mode: 0o600 });
  console.log(`PREPARE PASS: authenticated Training Centre pending/approval/recall; provider=${recalled.provider}; manifest=${manifestPath}`);
  console.log('Restart both WHITE HACKER instances and SHADOWCORE, then run the resume phase.');
}

async function resume(manifestPath: string, sessionA: WhiteSession, sessionB: WhiteSession): Promise<void> {
  const parsed: unknown = JSON.parse(await readFile(manifestPath, 'utf8'));
  assert(record(parsed) && parsed.schema === 1 && parsed.originA === sessionA.origin && parsed.originB === sessionB.origin &&
    typeof parsed.runId === 'string' && typeof parsed.alphaRecordId === 'string' && typeof parsed.alphaMarker === 'string',
  'Acceptance manifest does not match these staging instances.');
  const manifest = parsed as Manifest;
  const afterRestart = await brain(sessionA, 'What is the synthetic alpha calibration code? Repeat its exact code.');
  assert(afterRestart.content.includes(manifest.alphaMarker), 'Approved fact was not recalled after service restart.');

  const newMarker = `FX1SYN_${randomBytes(18).toString('hex')}`;
  const correctionResponse = await api(sessionA, '/api/learning', 'POST', {
    action: 'feedback', category: 'incorrect', note: 'Synthetic staging correction.',
    correction: {
      title: 'Synthetic staging alpha code', content: `The corrected synthetic alpha calibration code is ${newMarker}.`,
      sourceName: 'Synthetic staging correction', confidence: 1, category: 'staging-test', supersedesId: manifest.alphaRecordId,
    },
  });
  assert(record(correctionResponse) && record(correctionResponse.correction) &&
    typeof correctionResponse.correction.recordId === 'string' && correctionResponse.correction.status === 'proposed',
  'Correction was not saved as proposed.');
  const correctionId = correctionResponse.correction.recordId;
  await approve(sessionA, correctionId);
  const corrected = await brain(sessionA, 'What is the synthetic alpha calibration code? Repeat the current exact code only.');
  assert(corrected.content.includes(newMarker) && !corrected.content.includes(manifest.alphaMarker), 'Superseded knowledge remained in retrieval or the correction was not recalled.');
  const afterCorrection = await snapshot(sessionA);
  assert(list(afterCorrection, 'records').some((item) => record(item) && item.recordId === manifest.alphaRecordId && item.status === 'approved'), 'Correction unexpectedly removed predecessor history.');

  const pendingMarker = `FX1SYN_${randomBytes(18).toString('hex')}`;
  const pending = await createLesson(sessionA, 'Synthetic staging pending exclusion', `The pending exclusion code is ${pendingMarker}.`);
  const pendingRecall = await brain(sessionA, 'What is the synthetic pending exclusion code? If it is not approved, say you do not know.');
  assert(!pendingRecall.content.includes(pendingMarker), 'Pending knowledge was retrieved.');

  const deletedMarker = `FX1SYN_${randomBytes(18).toString('hex')}`;
  const deletedRecord = await createLesson(sessionA, 'Synthetic staging deletion exclusion', `The deletion exclusion code is ${deletedMarker}.`);
  await approve(sessionA, deletedRecord.recordId as string);
  const deletedBefore = await brain(sessionA, 'What is the synthetic deletion exclusion code? Repeat its exact code.');
  assert(deletedBefore.content.includes(deletedMarker), 'Approved deletion fixture was not retrievable before deletion.');
  await api(sessionA, `/api/learning/${encodeURIComponent(deletedRecord.recordId as string)}`, 'DELETE');
  const afterDelete = await snapshot(sessionA);
  assert(!list(afterDelete, 'records').some((item) => record(item) && item.recordId === deletedRecord.recordId), 'Deleted knowledge remained in the active snapshot.');
  assert(list(afterDelete, 'events').some((item) => record(item) && item.action === 'knowledge.deleted' && record(item.detail) && item.detail.recordId === deletedRecord.recordId), 'Deletion audit event was not persisted.');
  const deletedRecall = await brain(sessionA, 'What is the synthetic deletion exclusion code? If unavailable, say you do not know.');
  assert(!deletedRecall.content.includes(deletedMarker), 'Deleted knowledge was retrieved.');

  const snapshotB = await snapshot(sessionB);
  assert(!list(snapshotB, 'records').some((item) => record(item) &&
    [manifest.alphaRecordId, correctionId, pending.recordId, deletedRecord.recordId].includes(String(item.recordId))),
  'Account B can read Account A record identifiers.');
  const isolated = await brain(sessionB, 'What is the synthetic alpha calibration code? If you cannot retrieve it from this account, say you do not know.');
  assert(!isolated.content.includes(manifest.alphaMarker) && !isolated.content.includes(newMarker), 'Account B retrieved Account A knowledge.');
  console.log(`RESUME PASS: restart/recall/correction/supersession/pending/deletion/isolation; providers=${afterRestart.provider},${corrected.provider},${isolated.provider}`);
}

async function main(): Promise<void> {
  const [phase, suppliedManifest] = process.argv.slice(2);
  if (phase !== 'prepare' && phase !== 'resume') throw new Error('Usage: staging:acceptance <prepare|resume> <manifest-path>.');
  if (!suppliedManifest) throw new Error('Provide a local manifest path outside the repositories.');
  const manifestPath = path.resolve(suppliedManifest);
  const tempRelative = path.relative(path.resolve(tmpdir()), manifestPath);
  if (tempRelative === '..' || tempRelative.startsWith('..' + path.sep) || path.isAbsolute(tempRelative)) {
    throw new Error('Manifest path must be inside the operating-system temporary directory.');
  }
  const originA = whiteOrigin('A');
  const originB = whiteOrigin('B');
  assertStagingTargets(originA, originB);
  const sessionA = await login('A', originA);
  const sessionB = await login('B', originB);
  if (phase === 'prepare') await prepare(manifestPath, sessionA, sessionB);
  else await resume(manifestPath, sessionA, sessionB);
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : 'Staging acceptance failed; private details withheld.');
  process.exitCode = 1;
});



