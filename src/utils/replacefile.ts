import { randomBytes } from 'node:crypto';
import { open, realpath, rename, stat, unlink } from 'node:fs/promises';

async function targetOf(path: string): Promise<{ path: string; mode?: number }> {
  try {
    const real = await realpath(path);
    return { path: real, mode: (await stat(real)).mode & 0o777 };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { path };
    throw err;
  }
}

/**
 * Replace the whole content of a file in one step. The new text goes to a
 * temporary file next to it, is flushed to disk, and is then renamed over the
 * old one, so a reader or a crash sees the old file or the new one and never
 * half of either. A symlink keeps pointing at the same file, and the file
 * keeps its permissions.
 */
export async function replaceFile(path: string, text: string): Promise<void> {
  const target = await targetOf(path);
  const temp = `${target.path}.${randomBytes(6).toString('hex')}.tmp`;
  try {
    const handle = await open(temp, 'wx', target.mode ?? 0o666);
    try {
      if (target.mode !== undefined) await handle.chmod(target.mode);
      await handle.writeFile(text, 'utf8');
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(temp, target.path);
  } catch (err) {
    await unlink(temp).catch(() => undefined);
    throw err;
  }
}
