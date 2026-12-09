import { describe, expect, it } from 'vitest';
import { decodeLegacyAddress, encodeP2pkh, encodeP2sh, hash160, publicKeyToP2pkh } from '../src/btc';
import { generateKeyPair } from '../src/crypto/secp256k1';
import { InputError } from '../src/errors';
import { bytesToHex, hexToBytes } from '../src/utils/bytes';

describe('legacy base58check addresses', () => {
  it('reads the genesis block P2PKH address', () => {
    expect(decodeLegacyAddress('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa')).toEqual({
      network: 'mainnet',
      type: 'p2pkh',
      program: '62e907b15cbf27d5425399ebf6f0fb50ebb88f18',
    });
  });

  it('reads a mainnet P2SH address', () => {
    expect(decodeLegacyAddress('3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy')).toEqual({
      network: 'mainnet',
      type: 'p2sh',
      program: 'b472a266d0bd89c13706a4132ccfb16f7c3b9fcb',
    });
  });

  it('encodes the same hashes back to the same strings', () => {
    expect(encodeP2pkh(hexToBytes('62e907b15cbf27d5425399ebf6f0fb50ebb88f18'))).toBe(
      '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'
    );
    expect(encodeP2sh(hexToBytes('b472a266d0bd89c13706a4132ccfb16f7c3b9fcb'))).toBe(
      '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy'
    );
  });

  it('round-trips on testnet with the m/n and 2 prefixes', () => {
    const hash = hexToBytes('62e907b15cbf27d5425399ebf6f0fb50ebb88f18');
    const p2pkh = encodeP2pkh(hash, 'testnet');
    const p2sh = encodeP2sh(hash, 'testnet');
    expect(p2pkh[0] === 'm' || p2pkh[0] === 'n').toBe(true);
    expect(p2sh[0]).toBe('2');
    expect(decodeLegacyAddress(p2pkh)).toEqual({ network: 'testnet', type: 'p2pkh', program: bytesToHex(hash) });
    expect(decodeLegacyAddress(p2sh)).toEqual({ network: 'testnet', type: 'p2sh', program: bytesToHex(hash) });
  });

  it('trims surrounding whitespace', () => {
    expect(decodeLegacyAddress('  1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa\n').type).toBe('p2pkh');
  });

  it('rejects a changed character', () => {
    expect(() => decodeLegacyAddress('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb')).toThrow(InputError);
  });

  it('rejects characters outside the base58 alphabet', () => {
    expect(() => decodeLegacyAddress('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfN0')).toThrow(/base58check/);
  });

  it('rejects an empty string and a bech32 address', () => {
    expect(() => decodeLegacyAddress('')).toThrow(/must not be empty/);
    expect(() => decodeLegacyAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4')).toThrow(InputError);
  });

  it('rejects hashes of the wrong length', () => {
    expect(() => encodeP2pkh(new Uint8Array(19))).toThrow(/20 bytes/);
    expect(() => encodeP2sh(new Uint8Array(21))).toThrow(/20 bytes/);
  });

  it('rejects an unknown network when encoding', () => {
    expect(() => encodeP2pkh(new Uint8Array(20), 'regtest' as never)).toThrow(/unsupported Bitcoin network/);
  });
});

describe('publicKeyToP2pkh', () => {
  it('matches the well-known address of the generator point', () => {
    const g = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
    expect(publicKeyToP2pkh(g)).toBe('1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH');
  });

  it('hashes the compressed key, so decoding gives HASH160 back', () => {
    const { publicKey } = generateKeyPair();
    const out = decodeLegacyAddress(publicKeyToP2pkh(publicKey, 'testnet'));
    expect(out).toEqual({ network: 'testnet', type: 'p2pkh', program: bytesToHex(hash160(publicKey)) });
  });

  it('accepts hex input and refuses an uncompressed key', () => {
    const { publicKey } = generateKeyPair();
    expect(publicKeyToP2pkh(bytesToHex(publicKey))).toBe(publicKeyToP2pkh(publicKey));
    expect(() => publicKeyToP2pkh('04' + '11'.repeat(64))).toThrow(InputError);
  });
});
