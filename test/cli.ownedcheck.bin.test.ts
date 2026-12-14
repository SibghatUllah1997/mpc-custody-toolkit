import { spawnSync } from 'child_process';
import { existsSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { mnemonicToSeedSync } from '@scure/bip39';
import { HDKey } from '@scure/bip32';
import { describe, expect, it } from 'vitest';

const built = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist/src/cli.js');
const ABANDON = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const bip84 = HDKey.fromMasterSeed(mnemonicToSeedSync(ABANDON)).derive("m/84'/0'/0'").publicExtendedKey;
const recv0 = 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu';
const change0 = 'bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el';
const stranger = '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH';

function run(...args: string[]) {
  return spawnSync(process.execPath, [built, ...args], { encoding: 'utf8' });
}

describe.skipIf(!existsSync(built))('address-owned command', () => {
  it('exits 0 when every address belongs to the xpub', () => {
    const res = run('address-owned', '--xpub', bip84, '--addresses', `${recv0},${change0}`, '--chain', 'both', '--json');
    expect(res.status).toBe(0);
    const out = JSON.parse(res.stdout);
    expect(out).toMatchObject({ owned: 2, foreign: 0, invalid: 0 });
    expect(out.entries[1]).toMatchObject({ path: '1/0' });
  });

  it('exits 1 when an address is foreign or invalid', () => {
    const res = run('address-owned', '--xpub', bip84, '--addresses', `${recv0},${stranger},nope`, '--chain', 'both', '--json');
    expect(res.status).toBe(1);
    expect(JSON.parse(res.stdout)).toMatchObject({ owned: 1, foreign: 1, invalid: 1 });
  });

  it('fails clearly without --addresses', () => {
    const res = run('address-owned', '--xpub', bip84);
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/--addresses/);
  });

  it('prints readable text without --json', () => {
    const res = run('address-owned', '--xpub', bip84, '--addresses', recv0, '--chain', '0');
    expect(res.status).toBe(0);
    expect(res.stdout).toMatch(/owned/);
  });

  it('is listed in the help', () => {
    const res = run('--help');
    expect(res.stdout + res.stderr).toMatch(/address-owned/);
  });
});
