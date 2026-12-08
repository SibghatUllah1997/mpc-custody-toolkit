import { describe, expect, it } from 'vitest';
import { runAddress, runAddressInfo } from '../src/cli';
import { generateKeyPair } from '../src/crypto/secp256k1';
import { InputError } from '../src/errors';
import { bytesToHex } from '../src/utils/bytes';

describe('CLI address info', () => {
  it('describes a P2WPKH address and lowercases it', () => {
    const out = runAddressInfo(' BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4 ');
    expect(out).toEqual({
      address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
      network: 'mainnet',
      version: 0,
      program: '751e76e8199196d454941c45d1b3a323f1433bd6',
      type: 'p2wpkh',
    });
  });

  it('reads back both addresses that the address command prints for a key', () => {
    const publicKey = bytesToHex(generateKeyPair().publicKey);
    const addrs = runAddress(publicKey, { network: 'testnet' });
    expect(runAddressInfo(addrs.bitcoin)).toMatchObject({ network: 'testnet', type: 'p2wpkh' });
    expect(runAddressInfo(addrs.taproot)).toMatchObject({ network: 'testnet', type: 'p2tr', version: 1 });
  });

  it('throws an InputError for a bad checksum', () => {
    expect(() => runAddressInfo('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5')).toThrow(InputError);
  });
});
