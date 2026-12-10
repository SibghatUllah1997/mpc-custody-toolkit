import { describe, expect, it } from 'vitest';
import { decodeLegacyAddress, hash160, publicKeyToP2shP2wpkh } from '../src/btc';
import { generateKeyPair } from '../src/crypto/secp256k1';
import { InputError } from '../src/errors';
import { bytesToHex } from '../src/utils/bytes';

// Private key 1 (the generator point). Expected addresses were computed with an
// independent HASH160 / base58check implementation.
const KEY_ONE = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const KEY_ONE_MAINNET = '3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN';
const KEY_ONE_TESTNET = '2NAUYAHhujozruyzpsFRP63mbrdaU5wnEpN';

describe('P2SH-P2WPKH addresses', () => {
  it('matches a known address for private key 1', () => {
    expect(publicKeyToP2shP2wpkh(KEY_ONE)).toBe(KEY_ONE_MAINNET);
    expect(publicKeyToP2shP2wpkh(KEY_ONE, 'testnet')).toBe(KEY_ONE_TESTNET);
  });

  it('is a script-hash address on the right network', () => {
    expect(publicKeyToP2shP2wpkh(KEY_ONE).startsWith('3')).toBe(true);
    expect(decodeLegacyAddress(KEY_ONE_TESTNET)).toMatchObject({ network: 'testnet', type: 'p2sh' });
  });

  it('hashes the 0014 redeem script, not the bare key', () => {
    const key = bytesToHex(generateKeyPair().publicKey);
    const redeem = new Uint8Array([0x00, 0x14, ...hash160(Uint8Array.from(Buffer.from(key, 'hex')))]);
    expect(decodeLegacyAddress(publicKeyToP2shP2wpkh(key)).program).toBe(bytesToHex(hash160(redeem)));
  });

  it('rejects a key that is not a compressed point', () => {
    expect(() => publicKeyToP2shP2wpkh('04' + '11'.repeat(32))).toThrow(InputError);
  });
});
