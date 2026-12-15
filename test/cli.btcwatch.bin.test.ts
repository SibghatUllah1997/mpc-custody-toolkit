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

describe.skipIf(!existsSync(built))('btc-addresses command', () => {
  it('prints the BIP-84 receive addresses as JSON', () => {
    const res = run('btc-addresses', '--xpub', bip84, '--kind', 'p2wpkh', '--chain', '0', '--count', '2', '--json');
    expect(res.status).toBe(0);
    const out = JSON.parse(res.stdout);
    expect(out.kind).toBe('p2wpkh');
    expect(out.addresses.map((a: { address: string }) => a.address)).toEqual([
      'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu',
      'bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g',
    ]);
  });

  it('switches to testnet prefixes', () => {
    const res = run('btc-addresses', '--xpub', bip84, '--kind', 'p2wpkh', '--chain', '0', '--count', '1', '--network', 'testnet', '--json');
    expect(JSON.parse(res.stdout).addresses[0].address.startsWith('tb1q')).toBe(true);
  });

  it('fails clearly without --kind or with a private key', () => {
    const noKind = run('btc-addresses', '--xpub', bip84);
    expect(noKind.status).not.toBe(0);
    expect(noKind.stderr).toMatch(/--kind is required/);
    const xprv = HDKey.fromMasterSeed(mnemonicToSeedSync(ABANDON)).privateExtendedKey;
    const priv = run('btc-addresses', '--xpub', xprv, '--kind', 'p2wpkh');
    expect(priv.status).not.toBe(0);
    expect(priv.stderr).toMatch(/xpub keys only/);
  });

  it('lists from a zpub without --kind', () => {
    const zpub = encodeSlip132(bip84, 'zpub');
    const res = run('btc-addresses', '--xpub', zpub, '--chain', '0', '--count', '1', '--json');
    expect(res.status).toBe(0);
    expect(JSON.parse(res.stdout)).toMatchObject({
      kind: 'p2wpkh',
      addresses: [{ address: 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu' }],
    });
  });
});

describe.skipIf(!existsSync(built))('address-find command', () => {
  it('exits 0 and prints the path of an address the xpub owns', () => {
    const res = run('address-find', '--xpub', bip84, '--address', 'bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el', '--chain', 'both', '--json');
    expect(res.status).toBe(0);
    expect(JSON.parse(res.stdout)).toMatchObject({ found: true, chain: 1, index: 0, path: '1/0', type: 'p2wpkh' });
  });

  it('exits 1 when the address is not in the scanned range', () => {
    const res = run('address-find', '--xpub', bip84, '--address', 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', '--chain', '0', '--limit', '5', '--json');
    expect(res.status).toBe(1);
    expect(JSON.parse(res.stdout)).toMatchObject({ found: false, scanned: 5 });
  });

  it('rejects a chain other than 0, 1 or both', () => {
    const res = run('address-find', '--xpub', bip84, '--address', 'bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el', '--chain', '2');
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/--chain must be 0, 1 or both/);
  });

  it('prints readable text without --json', () => {
    const res = run('address-find', '--xpub', bip84, '--address', 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu', '--chain', '0');
    expect(res.status).toBe(0);
    expect(res.stdout).toMatch(/found/);
    expect(res.stdout).toMatch(/0\/0/);
  });
});
