import { describe, expect, it } from 'vitest';
import { runAddress, runAddressInfo, runAddressMatch } from '../src/cli';
import { publicKeyToP2pkh, publicKeyToP2shP2wpkh } from '../src/btc';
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

  it('describes legacy P2PKH and P2SH addresses and keeps their case', () => {
    expect(runAddressInfo(' 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa ')).toEqual({
      address: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
      network: 'mainnet',
      type: 'p2pkh',
      program: '62e907b15cbf27d5425399ebf6f0fb50ebb88f18',
    });
    expect(runAddressInfo('3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy')).toMatchObject({
      network: 'mainnet',
      type: 'p2sh',
      program: 'b472a266d0bd89c13706a4132ccfb16f7c3b9fcb',
    });
  });

  it('reads back a testnet P2PKH address made from a key', () => {
    const publicKey = bytesToHex(generateKeyPair().publicKey);
    expect(runAddressInfo(publicKeyToP2pkh(publicKey, 'testnet'))).toMatchObject({
      network: 'testnet',
      type: 'p2pkh',
    });
  });

  it('throws an InputError for a bad legacy checksum', () => {
    expect(() => runAddressInfo('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb')).toThrow(InputError);
  });

  it('throws an InputError for a bad checksum', () => {
    expect(() => runAddressInfo('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5')).toThrow(InputError);
  });
});

describe('CLI address match', () => {
  const pair = generateKeyPair();
  const publicKey = bytesToHex(pair.publicKey);

  it('confirms each address that the address command prints for the key', () => {
    const addrs = runAddress(publicKey);
    for (const addr of [addrs.bitcoin, addrs.taproot, addrs.legacy]) {
      expect(runAddressMatch(addr, publicKey)).toMatchObject({ matches: true, address: addr, publicKey });
    }
  });

  it('confirms the wrapped segwit address and lowercases a segwit one', () => {
    expect(runAddressMatch(publicKeyToP2shP2wpkh(publicKey), publicKey)).toMatchObject({
      matches: true,
      type: 'p2sh-p2wpkh',
    });
    const upper = runAddress(publicKey).bitcoin.toUpperCase();
    expect(runAddressMatch(upper, publicKey).address).toBe(upper.toLowerCase());
  });

  it('reports a different key with a reason instead of throwing', () => {
    const other = bytesToHex(generateKeyPair().publicKey);
    const out = runAddressMatch(runAddress(publicKey).bitcoin, other);
    expect(out.matches).toBe(false);
    expect(out.reason).toMatch(/does not belong/);
  });

  it('throws an InputError for a malformed address or key', () => {
    expect(() => runAddressMatch('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5', publicKey)).toThrow(InputError);
    expect(() => runAddressMatch(runAddress(publicKey).bitcoin, 'zz')).toThrow(InputError);
  });
});
