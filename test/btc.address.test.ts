import { describe, expect, it } from 'vitest';
import { getPublicKeyCompressed } from '../src/crypto/secp256k1';
import {
  BITCOIN_HRP,
  P2WPKH_PROGRAM_BYTES,
  P2WPKH_WITNESS_VERSION,
  encodeP2wpkh,
  hash160,
  publicKeyToP2wpkh,
} from '../src/btc';
import { InputError } from '../src/errors';
import { bytesToHex, hexToBytes } from '../src/utils/bytes';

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

describe('hash160', () => {
  it('is the 20-byte HASH160 used in the BIP-173 P2WPKH example', () => {
    const pubkey = hexToBytes('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
    const digest = hash160(pubkey);
    expect(digest).toHaveLength(P2WPKH_PROGRAM_BYTES);
    expect(bytesToHex(digest)).toBe('751e76e8199196d454941c45d1b3a323f1433bd6');
  });
});

describe('encodeP2wpkh', () => {
  it('matches the BIP-173 P2WPKH example', () => {
    const program = hexToBytes('751e76e8199196d454941c45d1b3a323f1433bd6');
    expect(encodeP2wpkh(program)).toBe('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
    expect(encodeP2wpkh(program, 'testnet')).toBe('tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx');
    expect(BITCOIN_HRP.mainnet).toBe('bc');
    expect(BITCOIN_HRP.testnet).toBe('tb');
    expect(P2WPKH_WITNESS_VERSION).toBe(0);
  });

  it('rejects a program that is not 20 bytes', () => {
    expectCode(() => encodeP2wpkh(new Uint8Array(19)), 'invalid-length', /20 bytes/);
    expectCode(() => encodeP2wpkh(1 as never), 'invalid-type', /bytes/);
  });
});

describe('publicKeyToP2wpkh', () => {
  it('derives the BIP-173 address of secp256k1 generator from a compressed key', () => {
    const one = new Uint8Array(32);
    one[31] = 1;
    const compressed = getPublicKeyCompressed(one);
    expect(bytesToHex(compressed)).toBe('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
    expect(publicKeyToP2wpkh(compressed)).toBe('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
    expect(publicKeyToP2wpkh(bytesToHex(compressed))).toBe('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
    expect(publicKeyToP2wpkh(compressed, 'testnet')).toBe('tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx');
  });

  it('rejects a point that is not a compressed secp256k1 key', () => {
    expectCode(() => publicKeyToP2wpkh('02' + '00'.repeat(32)), 'invalid-range', /compressed secp256k1/);
    expectCode(() => publicKeyToP2wpkh('aa'), 'invalid-length', /expected 33 bytes/);
  });
});
