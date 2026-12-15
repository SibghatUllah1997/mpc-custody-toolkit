import { spawnSync } from 'child_process';
import { existsSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { mnemonicToSeedSync } from '@scure/bip39';
import { HDKey } from '@scure/bip32';
import { describe, expect, it } from 'vitest';
import { encodeSlip132 } from '../src/hd';

const built = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist/src/cli.js');
const ABANDON = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const bip84 = HDKey.fromMasterSeed(mnemonicToSeedSync(ABANDON)).derive("m/84'/0'/0'").publicExtendedKey;

function run(...args: string[]) {
  return spawnSync(process.execPath, [built, ...args], { encoding: 'utf8' });
}

describe.skipIf(!existsSync(built))('descriptor command', () => {
  it('prints a checksummed descriptor as JSON', () => {
    const res = run('descriptor', '--xpub', bip84, '--kind', 'p2wpkh', '--chain', '0', '--json');
    expect(res.status).toBe(0);
    const out = JSON.parse(res.stdout);
    expect(out.script).toBe(`wpkh(${bip84}/0/*)`);
    expect(out.descriptor.startsWith(out.script + '#')).toBe(true);
    expect(out.descriptor.split('#')[1]).toHaveLength(8);
  });

  it('infers kind from a zpub without --kind', () => {
    const zpub = encodeSlip132(bip84, 'zpub');
    const res = run('descriptor', '--xpub', zpub, '--chain', '0', '--json');
    expect(res.status).toBe(0);
    expect(JSON.parse(res.stdout)).toMatchObject({ kind: 'p2wpkh', xpub: bip84 });
  });

  it('fails clearly without --kind on a plain xpub', () => {
    const res = run('descriptor', '--xpub', bip84);
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/--kind is required/);
  });

  it('is listed in the help', () => {
    const res = run('--help');
    expect(res.stdout + res.stderr).toMatch(/descriptor --xpub/);
  });
});
