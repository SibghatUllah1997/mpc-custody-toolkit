import { bech32, bech32m } from '@scure/base';
import { describe, expect, it } from 'vitest';
import { decodeSegwitAddress, publicKeyToP2tr, publicKeyToP2wpkh } from '../src/btc';
import { generateKeyPair } from '../src/crypto/secp256k1';
import { InputError } from '../src/errors';
import { bytesToHex } from '../src/utils/bytes';

function expectCode(fn: () => unknown, code: InputError['code'], pattern: RegExp): void {
  try {
    fn();
    throw new Error('expected throw');
  } catch (err) {
    expect(err).toBeInstanceOf(InputError);
    expect((err as InputError).code).toBe(code);
    expect((err as InputError).message).toMatch(pattern);
  }
}

describe('decodeSegwitAddress', () => {
  it('reads the BIP-173 P2WPKH example', () => {
    expect(decodeSegwitAddress('BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4')).toEqual({
      network: 'mainnet',
      version: 0,
      program: '751e76e8199196d454941c45d1b3a323f1433bd6',
      type: 'p2wpkh',
    });
  });

  it('reads a testnet P2WSH address', () => {
    const out = decodeSegwitAddress('tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7');
    expect(out.network).toBe('testnet');
    expect(out.type).toBe('p2wsh');
    expect(out.program).toBe('1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262');
  });

  it('reads a taproot address', () => {
    const out = decodeSegwitAddress('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0');
    expect(out.version).toBe(1);
    expect(out.type).toBe('p2tr');
    expect(out.program).toBe('79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
  });

  it('keeps unknown future versions as witness-unknown', () => {
    const out = decodeSegwitAddress('BC1SW50QGDZ25J');
    expect(out).toEqual({ network: 'mainnet', version: 16, program: '751e', type: 'witness-unknown' });
  });

  it('trims whitespace and accepts upper case', () => {
    const lower = decodeSegwitAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
    expect(decodeSegwitAddress('  BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4\n')).toEqual(lower);
  });

  it('round-trips addresses built from a public key', () => {
    const pub = bytesToHex(generateKeyPair().publicKey);
    for (const network of ['mainnet', 'testnet'] as const) {
      expect(decodeSegwitAddress(publicKeyToP2wpkh(pub, network))).toMatchObject({ network, type: 'p2wpkh' });
      expect(decodeSegwitAddress(publicKeyToP2tr(pub, network))).toMatchObject({ network, type: 'p2tr' });
    }
  });
});

describe('decodeSegwitAddress rejects', () => {
  it('an unknown prefix', () => {
    expectCode(() => decodeSegwitAddress('tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty'), 'invalid-range', /prefix/);
  });

  it('a bad checksum', () => {
    expectCode(() => decodeSegwitAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5'), 'invalid-range', /checksum/);
  });

  it('mixed case', () => {
    expectCode(
      () => decodeSegwitAddress('tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7'),
      'invalid-range',
      /mix/
    );
  });

  it('empty input and non-strings', () => {
    expectCode(() => decodeSegwitAddress('  '), 'invalid-length', /empty/);
    expectCode(() => decodeSegwitAddress(42 as unknown as string), 'invalid-type', /string/);
  });

  it('a version above 16', () => {
    expectCode(() => decodeSegwitAddress('BC13W508D6QEJXTDG4Y5R3ZARVARY0C5XW7KN40WF2'), 'invalid-range', /version/);
  });

  it('programs that are too short, too long, or the wrong size for version 0', () => {
    const short = bech32m.encode('bc', [1, ...bech32m.toWords(Uint8Array.of(7))]);
    const long = bech32m.encode('bc', [1, ...bech32m.toWords(new Uint8Array(41).fill(7))]);
    const v0 = bech32.encode('bc', [0, ...bech32.toWords(new Uint8Array(16).fill(7))]);
    expectCode(() => decodeSegwitAddress(short), 'invalid-length', /2 to 40/);
    expectCode(() => decodeSegwitAddress(long), 'invalid-length', /2 to 40/);
    expectCode(() => decodeSegwitAddress(v0), 'invalid-length', /20 or 32/);
  });

  it('the wrong checksum variant for the version', () => {
    const program = new Uint8Array(20).fill(9);
    const v0m = bech32m.encode('tb', [0, ...bech32m.toWords(program)]);
    const v1b = bech32.encode('bc', [1, ...bech32.toWords(new Uint8Array(32).fill(9))]);
    expectCode(() => decodeSegwitAddress(v0m), 'invalid-range', /bech32, not bech32m/);
    expectCode(() => decodeSegwitAddress(v1b), 'invalid-range', /must use bech32m/);
  });
});
