import { spawnSync } from 'child_process';
import { existsSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { describe, expect, it } from 'vitest';

const built = join(dirname(fileURLToPath(import.meta.url)), '..', 'dist/src/cli.js');
const addr = 'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0';

function run(...args: string[]) {
  return spawnSync(process.execPath, [built, ...args], { encoding: 'utf8' });
}

describe.skipIf(!existsSync(built))('address-info command', () => {
  it('prints the decoded fields as JSON', () => {
    const res = run('address-info', '--address', addr, '--json');
    expect(res.status).toBe(0);
    expect(JSON.parse(res.stdout)).toEqual({
      address: addr,
      network: 'mainnet',
      version: 1,
      program: '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
      type: 'p2tr',
    });
  });

  it('prints readable text without --json', () => {
    const res = run('address-info', '--address', addr);
    expect(res.status).toBe(0);
    expect(res.stdout).toMatch(/p2tr/);
    expect(res.stdout).toMatch(/mainnet/);
  });

  it('reads a legacy address and prints it as JSON', () => {
    const res = run('address-info', '--address', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', '--json');
    expect(res.status).toBe(0);
    expect(JSON.parse(res.stdout)).toEqual({
      address: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
      network: 'mainnet',
      type: 'p2pkh',
      program: '62e907b15cbf27d5425399ebf6f0fb50ebb88f18',
    });
  });

  it('exits non-zero on a legacy address with a bad checksum', () => {
    const res = run('address-info', '--address', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb');
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/checksum/);
  });

  it('needs --address', () => {
    const res = run('address-info');
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/requires --address/);
  });

  it('exits non-zero on an invalid address', () => {
    const res = run('address-info', '--address', 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5');
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/checksum/);
  });
});
