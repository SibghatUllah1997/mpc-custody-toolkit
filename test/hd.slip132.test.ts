import { mnemonicToSeedSync } from '@scure/bip39';
import { HDKey } from '@scure/bip32';
import { describe, expect, it } from 'vitest';
import { InputError } from '../src/errors';
import {
  EXTENDED_KEY_BYTES,
  XPUB_VERSION,
  decodeExtendedPublicKey,
  encodeSlip132,
  recodeExtendedKey,
  slip132PrefixInfo,
} from '../src/hd';

const ABANDON = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

function xpubAt(path: string): string {
  return HDKey.fromMasterSeed(mnemonicToSeedSync(ABANDON)).derive(path).publicExtendedKey;
}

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

describe('slip132PrefixInfo', () => {
  it('names the script type and network of a public prefix', () => {
    expect(slip132PrefixInfo('zpub')).toMatchObject({ network: 'mainnet', kind: 'p2wpkh', private: false });
    expect(slip132PrefixInfo('ypub')).toMatchObject({ kind: 'p2sh-p2wpkh' });
    expect(slip132PrefixInfo('vpub')).toMatchObject({ network: 'testnet', kind: 'p2wpkh' });
    expect(slip132PrefixInfo('upub')).toMatchObject({ network: 'testnet', kind: 'p2sh-p2wpkh' });
    expect(slip132PrefixInfo('xpub')?.kind).toBeUndefined();
    expect(slip132PrefixInfo('tpub')?.network).toBe('testnet');
    expect(slip132PrefixInfo('Ypub')?.scriptHash).toBe(true);
  });

  it('ignores private prefixes and junk', () => {
    expect(slip132PrefixInfo('zprv')).toBeUndefined();
    expect(slip132PrefixInfo('xprv')).toBeUndefined();
    expect(slip132PrefixInfo('nope')).toBeUndefined();
    expect(slip132PrefixInfo(1 as never)).toBeUndefined();
  });
});

describe('encodeSlip132 and decodeExtendedPublicKey', () => {
  const bip84 = xpubAt("m/84'/0'/0'");
  const bip49 = xpubAt("m/49'/0'/0'");

  it('round-trips a BIP-84 xpub through zpub and back', () => {
    const zpub = encodeSlip132(bip84, 'zpub');
    expect(zpub.startsWith('zpub')).toBe(true);
    expect(zpub).not.toBe(bip84);
    const decoded = decodeExtendedPublicKey(zpub);
    expect(decoded).toMatchObject({ prefix: 'zpub', network: 'mainnet', kind: 'p2wpkh', scriptHash: false, xpub: bip84 });
    expect(HDKey.fromExtendedKey(decoded.xpub).publicExtendedKey).toBe(bip84);
  });

  it('round-trips a BIP-49 xpub through ypub', () => {
    const ypub = encodeSlip132(bip49, 'ypub');
    expect(ypub.startsWith('ypub')).toBe(true);
    expect(decodeExtendedPublicKey(ypub)).toMatchObject({
      prefix: 'ypub',
      kind: 'p2sh-p2wpkh',
      xpub: bip49,
    });
  });

  it('keeps a stable zpub for the BIP-84 abandon account', () => {
    const zpub =
      'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs';
    expect(encodeSlip132(bip84, 'zpub')).toBe(zpub);
    expect(decodeExtendedPublicKey(`  ${zpub}  `).xpub).toBe(bip84);
  });

  it('recodes to the testnet vpub/upub forms and keeps the same node', () => {
    const vpub = encodeSlip132(bip84, 'vpub');
    expect(vpub.startsWith('vpub')).toBe(true);
    expect(decodeExtendedPublicKey(vpub)).toMatchObject({ prefix: 'vpub', network: 'testnet', kind: 'p2wpkh', xpub: bip84 });
    const upub = encodeSlip132(bip49, 'upub');
    expect(decodeExtendedPublicKey(upub)).toMatchObject({ prefix: 'upub', network: 'testnet', kind: 'p2sh-p2wpkh', xpub: bip49 });
  });

  it('leaves a plain xpub as xpub and still reports no implied kind', () => {
    expect(encodeSlip132(bip84, 'xpub')).toBe(bip84);
    expect(decodeExtendedPublicKey(bip84)).toMatchObject({ prefix: 'xpub', network: 'mainnet', scriptHash: false, xpub: bip84 });
    expect(decodeExtendedPublicKey(bip84).kind).toBeUndefined();
  });

  it('accepts a tpub and a script-hash Ypub/Zpub as public keys', () => {
    const tpub = encodeSlip132(bip84, 'tpub');
    expect(decodeExtendedPublicKey(tpub)).toMatchObject({ prefix: 'tpub', network: 'testnet', xpub: bip84 });
    const zpubScript = encodeSlip132(bip84, 'Zpub');
    expect(decodeExtendedPublicKey(zpubScript)).toMatchObject({ prefix: 'Zpub', scriptHash: true, xpub: bip84 });
    expect(decodeExtendedPublicKey(zpubScript).kind).toBeUndefined();
  });

  it('refuses private keys, junk, empty input and a private prefix target', () => {
    const xprv = HDKey.fromMasterSeed(mnemonicToSeedSync(ABANDON)).privateExtendedKey;
    expectCode(() => decodeExtendedPublicKey(xprv), 'invalid-type', /xpub keys only/);
    expectCode(() => decodeExtendedPublicKey(encodeSlip132(bip84, 'xpub').replace(/^xpub/, 'zprv')), 'invalid-type', /base58check|unknown version/);
    const zprv = recodeExtendedKey(xprv, 0x04b2430c);
    expectCode(() => decodeExtendedPublicKey(zprv), 'invalid-type', /xpub keys only/);
    expectCode(() => decodeExtendedPublicKey(''), 'missing-value', /xpub is required/);
    expectCode(() => decodeExtendedPublicKey('xpub1notreal'), 'invalid-type', /base58check/);
    expectCode(() => encodeSlip132(bip84, 'zprv'), 'invalid-type', /public SLIP-132/);
    expectCode(() => encodeSlip132(bip84, ''), 'missing-value', /prefix/);
    expectCode(() => recodeExtendedKey(bip84, -1), 'invalid-range', /version/);
  });

  it('keeps EXTENDED_KEY_BYTES at the BIP-32 size', () => {
    expect(EXTENDED_KEY_BYTES).toBe(78);
    expect(XPUB_VERSION).toBe(0x0488b21e);
  });
});
