import { chmodSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'fs';
import { readFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { describe, expect, it } from 'vitest';
import { replaceFile } from '../src/utils/replacefile';

async function withDir(fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'mpc-replace-'));
  try {
    await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('replaceFile', () => {
  it('creates a file, then swaps its content and keeps its permissions', async () => {
    await withDir(async (dir) => {
      const file = join(dir, 'policy.json');
      await replaceFile(file, 'one');
      chmodSync(file, 0o640);
      await replaceFile(file, 'two');
      expect(readFileSync(file, 'utf8')).toBe('two');
      expect(statSync(file).mode & 0o777).toBe(0o640);
      expect(readdirSync(dir)).toEqual(['policy.json']);
    });
  });

  it('writes through a symlink instead of replacing it', async () => {
    await withDir(async (dir) => {
      const link = join(dir, 'current.json');
      writeFileSync(join(dir, 'v1.json'), 'one');
      symlinkSync(join(dir, 'v1.json'), link);
      await replaceFile(link, 'two');
      expect(lstatSync(link).isSymbolicLink()).toBe(true);
      expect(readFileSync(join(dir, 'v1.json'), 'utf8')).toBe('two');
    });
  });

  it('never shows a reader half a file', async () => {
    await withDir(async (dir) => {
      const file = join(dir, 'queue.json');
      const texts = ['a', 'b'].map((c) => c.repeat(400_000));
      await replaceFile(file, texts[0]);
      let done = false;
      const reader = (async () => {
        while (!done) expect(texts).toContain(await readFile(file, 'utf8'));
      })();
      for (let i = 1; i <= 20; i++) await replaceFile(file, texts[i % 2]);
      done = true;
      await reader;
    });
  });

  it('leaves no temporary file behind when it fails', async () => {
    await withDir(async (dir) => {
      mkdirSync(join(dir, 'taken'));
      await expect(replaceFile(join(dir, 'taken'), 'x')).rejects.toThrow();
      expect(readdirSync(dir)).toEqual(['taken']);
    });
  });
});
