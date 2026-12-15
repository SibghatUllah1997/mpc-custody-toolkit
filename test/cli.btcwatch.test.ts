import { mnemonicToSeedSync } from '@scure/bip39';
import { HDKey } from '@scure/bip32';
import { describe, expect, it } from 'vitest';
import { parseBtcWatchKind, parseFindChain, runAddressFind, runBtcAddresses } from '../src/cli';
import { InputError } from '../src/errors';
import { encodeSlip132 } from '../src/hd';

const ABANDON = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const bip84 = HDKey.fromMasterSeed(mnemonicToSeedSync(ABANDON)).derive("m/84'/0'/0'").publicExtendedKey;

describe('parseBtcWatchKind', () => {
  it('accepts the four kinds', () => {
    expect(parseBtcWatchKind('p2tr')).toBe('p2tr');
    expect(parseBtcWatchKind('p2sh-p2wpkh')).toBe('p2sh-p2wpkh');
  });

  it('says what is allowed when the kind is missing or wrong', () => {
    expect(() => parseBtcWatchKind(undefined)).toThrow(/--kind is required/);
    expect(() => parseBtcWatchKind('segwit')).toThrow(/--kind must be one of p2pkh/);
    expect(() => parseBtcWatchKind('segwit')).toThrow(InputError);
  });
});

describe('parseFindChain', () => {
  it('maps flags to 0, 1, both or undefined', () => {
    expect(parseFindChain(undefined)).toBeUndefined();
    expect(parseFindChain(0)).toBe(0);
    expect(parseFindChain('1')).toBe(1);
    expect(parseFindChain('both')).toBe('both');
  });

  it('refuses anything else', () => {
    expect(() => parseFindChain(2)).toThrow(/--chain must be 0, 1 or both/);
    expect(() => parseFindChain('change')).toThrow(/--chain/);
  });
});

describe('runBtcAddresses and runAddressFind', () => {
  it('lists addresses for one kind', () => {
    const out = runBtcAddresses({ xpub: bip84, kind: 'p2wpkh', chain: 0, count: 1 });
    expect(out.addresses[0].address).toBe('bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu');
  });

  it('lists from a zpub without passing kind', () => {
    const out = runBtcAddresses({ xpub: encodeSlip132(bip84, 'zpub'), chain: 0, count: 1 });
    expect(out.kind).toBe('p2wpkh');
    expect(out.addresses[0].address).toBe('bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu');
  });

  it('finds an address and lowercases a segwit one in the echo', () => {
    const out = runAddressFind({ xpub: bip84, address: ' BC1QNJG0JD8228AQ7EGYZACY8CYS3KNF9XVRERKF9G ', chain: 'both' });
    expect(out.address).toBe('bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g');
    expect(out).toMatchObject({ found: true, path: '0/1', type: 'p2wpkh' });
  });

  it('reports a miss without throwing', () => {
    const out = runAddressFind({ xpub: bip84, address: '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH', chain: 0, limit: 3 });
    expect(out).toEqual({ address: '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH', found: false, scanned: 3 });
  });
});
