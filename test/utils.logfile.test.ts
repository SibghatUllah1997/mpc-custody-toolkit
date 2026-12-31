import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { describe, expect, it } from 'vitest';
import { InputError } from '../src/errors';
import { appendLogLine, withFileLock } from '../src/utils/logfile';
import { explainError } from '../src/ux/errors';

async function withDir(fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'mpc-logfile-'));
  try {
    await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

describe('withFileLock', () => {
  it('runs one holder at a time and removes the lock file', async () => {
    await withDir(async (dir) => {
      const file = join(dir, 'log.jsonl');
      let inside = 0;
      let most = 0;
      await Promise.all(
        Array.from({ length: 8 }, () =>
          withFileLock(file, async () => {
            inside += 1;
            most = Math.max(most, inside);
            await pause(5);
            inside -= 1;
          })
        )
      );
      expect(most).toBe(1);
      expect(existsSync(`${file}.lock`)).toBe(false);
    });
  });

  it('releases the lock when the work throws', async () => {
    await withDir(async (dir) => {
      const file = join(dir, 'log.jsonl');
      await expect(withFileLock(file, () => Promise.reject(new Error('disk on fire')))).rejects.toThrow('disk on fire');
      expect(await withFileLock(file, async () => 'again', { waitMs: 0 })).toBe('again');
    });
  });

  it('never takes over a lock that is still there, and says whose it is', async () => {
    await withDir(async (dir) => {
      const file = join(dir, 'log.jsonl');
      const left = JSON.stringify({ token: 'x', pid: 4242, host: 'cold-room', at: '2020-01-01T00:00:00.000Z' });
      writeFileSync(`${file}.lock`, left);
      let ran = false;
      const err = await withFileLock(file, async () => void (ran = true), { waitMs: 30 }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(InputError);
      expect((err as InputError).code).toBe('locked');
      expect((err as InputError).message).toMatch(/process 4242 on cold-room since 2020-01-01/);
      expect(explainError(err).hint).toMatch(/delete the \.lock file/);
      expect(ran).toBe(false);
      expect(readFileSync(`${file}.lock`, 'utf8')).toBe(left);
    });
  });

  it('leaves a lock alone that someone else took after ours was deleted', async () => {
    await withDir(async (dir) => {
      const file = join(dir, 'log.jsonl');
      const other = JSON.stringify({ token: 'theirs' });
      await withFileLock(file, async () => writeFileSync(`${file}.lock`, other));
      expect(readFileSync(`${file}.lock`, 'utf8')).toBe(other);
    });
  });

  it('uses one lock for a file and a symlink to it', async () => {
    await withDir(async (dir) => {
      mkdirSync(join(dir, 'real'));
      const file = join(dir, 'real', 'log.jsonl');
      writeFileSync(file, '');
      symlinkSync(file, join(dir, 'link.jsonl'));
      symlinkSync(join(dir, 'real'), join(dir, 'folder'));
      await withFileLock(file, async () => {
        for (const name of ['link.jsonl', 'folder/log.jsonl', 'folder/new.jsonl']) {
          const inner = withFileLock(join(dir, name), async () => 'in', { waitMs: 0 });
          if (name === 'folder/new.jsonl') expect(await inner).toBe('in');
          else await expect(inner).rejects.toMatchObject({ code: 'locked' });
        }
      });
    });
  });
});

describe('appendLogLine', () => {
  it('starts a new line when the file does not end in one', async () => {
    await withDir(async (dir) => {
      const file = join(dir, 'log.jsonl');
      await appendLogLine(file, 'one');
      expect(readFileSync(file, 'utf8')).toBe('one\n');
      writeFileSync(file, 'one');
      await appendLogLine(file, 'two');
      expect(readFileSync(file, 'utf8')).toBe('one\ntwo\n');
    });
  });
});
