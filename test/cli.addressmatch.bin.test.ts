import { spawnSync } from 'child_process';
import { existsSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { describe, expect, it } from 'vitest';

const built = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist/src/cli.js');
// Private key 1: the generator point and its well-known addresses.
const key = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const p2wpkh = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const p2pkh = '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH';
const wrapped = '3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN';

function run(...args: string[]) {
  return spawnSync(process.execPath, [built, ...args], { encoding: 'utf8' });
}

describe.skipIf(!existsSync(built))('address-match command', () => {
  it('exits 0 and prints the matched type as JSON', () => {
    const res = run('address-match', '--address', wrapped, '--pubkey', key, '--json');
    expect(res.status).toBe(0);
    expect(JSON.parse(res.stdout)).toEqual({
      address: wrapped,
      publicKey: key,
      matches: true,
      network: 'mainnet',
      type: 'p2sh-p2wpkh',
    });
  });

  it('exits 1 with a reason when the address is another key\'s', () => {
    const other = '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5';
    const res = run('address-match', '--address', p2pkh, '--pubkey', other, '--json');
    expect(res.status).toBe(1);
    const out = JSON.parse(res.stdout);
    expect(out.matches).toBe(false);
    expect(out.reason).toMatch(/does not belong/);
  });

  it('prints readable text without --json', () => {
    const res = run('address-match', '--address', p2wpkh, '--pubkey', key);
    expect(res.status).toBe(0);
    expect(res.stdout).toMatch(/p2wpkh/);
  });

  it('needs both flags', () => {
    expect(run('address-match', '--pubkey', key).stderr).toMatch(/requires --address/);
    expect(run('address-match', '--address', p2wpkh).stderr).toMatch(/requires --pubkey/);
  });

  it('reports a bad checksum as an error on stderr, not as a no', () => {
    const res = run('address-match', '--address', 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5', '--pubkey', key);
    expect(res.status).not.toBe(0);
    expect(res.stdout).toBe('');
    expect(res.stderr).toMatch(/checksum/);
  });
});
