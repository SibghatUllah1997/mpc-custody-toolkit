/**
 * Helpers for files that are read, checked and then changed: the append-only
 * logs, the approval queue and the policy files. Two processes doing that at
 * the same time could both act on the same old content. `withFileLock` makes
 * them take turns.
 */

import { randomBytes } from 'node:crypto';
import { open, readFile, realpath, unlink, type FileHandle } from 'node:fs/promises';
import { hostname } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { InputError } from '../errors/input.js';

/** How long a caller waits for another process before giving up. */
export const DEFAULT_LOCK_WAIT_MS = 5_000;
const LOCK_POLL_MS = 20;

export type FileLockOptions = {
  /** Milliseconds to wait for the lock. 0 tries once. */
  waitMs?: number;
};

type LockOwner = { token: string; pid: number; host: string; at: string };

function errorCode(err: unknown): string | undefined {
  return (err as NodeJS.ErrnoException | undefined)?.code;
}

/** Two names for one file (a symlink, a relative path) must share a lock. */
async function lockPathFor(path: string): Promise<string> {
  try {
    return `${await realpath(path)}.lock`;
  } catch (err) {
    if (errorCode(err) !== 'ENOENT') throw err;
  }
  return `${join(await realpath(dirname(path)), basename(path))}.lock`;
}

async function readOwner(lockPath: string): Promise<Partial<LockOwner> | undefined> {
  try {
    const doc = JSON.parse(await readFile(lockPath, 'utf8')) as unknown;
    return doc !== null && typeof doc === 'object' ? (doc as Partial<LockOwner>) : undefined;
  } catch {
    // Gone already, or its owner has not written it yet.
    return undefined;
  }
}

async function tryLock(lockPath: string, owner: LockOwner): Promise<boolean> {
  let handle: FileHandle;
  try {
    handle = await open(lockPath, 'wx');
  } catch (err) {
    if (errorCode(err) === 'EEXIST') return false;
    throw err;
  }
  try {
    await handle.writeFile(JSON.stringify(owner) + '\n', 'utf8');
  } catch (err) {
    await unlink(lockPath).catch(() => undefined);
    throw err;
  } finally {
    await handle.close();
  }
  return true;
}

async function release(lockPath: string, token: string): Promise<void> {
  const owner = await readOwner(lockPath);
  if (owner?.token !== token) return;
  await unlink(lockPath).catch((err: unknown) => {
    if (errorCode(err) !== 'ENOENT') throw err;
  });
}

async function lockedError(path: string, lockPath: string): Promise<InputError> {
  const owner = await readOwner(lockPath);
  const who =
    typeof owner?.pid === 'number' ? `process ${owner.pid} on ${owner.host} since ${owner.at}` : 'another process';
  return new InputError('locked', `${path} is locked by ${who} (${lockPath})`, 'file');
}

/**
 * Run `work` while holding `<path>.lock`. The lock file is created with
 * `O_EXCL`, so only one process gets it. A lock left behind by a crash is
 * never taken over: the caller gets a `locked` error naming the owner, and a
 * person decides whether that process is really gone.
 */
export async function withFileLock<T>(path: string, work: () => Promise<T>, opts?: FileLockOptions): Promise<T> {
  const lockPath = await lockPathFor(path);
  const owner: LockOwner = {
    token: randomBytes(16).toString('hex'),
    pid: process.pid,
    host: hostname(),
    at: new Date().toISOString(),
  };
  const giveUpAt = Date.now() + (opts?.waitMs ?? DEFAULT_LOCK_WAIT_MS);
  while (!(await tryLock(lockPath, owner))) {
    if (Date.now() >= giveUpAt) throw await lockedError(path, lockPath);
    await new Promise((resolve) => setTimeout(resolve, LOCK_POLL_MS));
  }
  try {
    return await work();
  } finally {
    await release(lockPath, owner.token);
  }
}

/**
 * Append one line and flush it to disk before returning. If the last line
 * has no newline (someone edited the file), start a new line first so the
 * two records do not run together.
 */
export async function appendLogLine(path: string, line: string): Promise<void> {
  const handle = await open(path, 'a+');
  try {
    const { size } = await handle.stat();
    let lead = '';
    if (size > 0) {
      const last = Buffer.alloc(1);
      await handle.read(last, 0, 1, size - 1);
      if (last[0] !== 0x0a) lead = '\n';
    }
    await handle.appendFile(`${lead}${line}\n`, 'utf8');
    await handle.sync();
  } finally {
    await handle.close();
  }
}
