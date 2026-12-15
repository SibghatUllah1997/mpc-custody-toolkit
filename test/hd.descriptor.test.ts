import { mnemonicToSeedSync } from '@scure/bip39';
import { HDKey } from '@scure/bip32';
import { describe, expect, it } from 'vitest';
import { InputError } from '../src/errors';
import {
  DESCRIPTOR_INPUT_CHARSET,
  checkDescriptorChecksum,
  descriptorChecksum,
  encodeOutputDescriptor,
  encodeSlip132,
  withDescriptorChecksum,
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

describe('descriptor checksum', () => {
  it('matches the BIP-380 raw(deadbeef) vector', () => {
    expect(DESCRIPTOR_INPUT_CHARSET).toHaveLength(95);
    expect(descriptorChecksum('raw(deadbeef)')).toBe('89f8spxm');
    expect(withDescriptorChecksum('raw(deadbeef)')).toBe('raw(deadbeef)#89f8spxm');
    expect(checkDescriptorChecksum('raw(deadbeef)#89f8spxm')).toBe(true);
  });

  it('rejects a missing, truncated, or mutated checksum', () => {
    expect(checkDescriptorChecksum('raw(deadbeef)')).toBe(false);
    expect(checkDescriptorChecksum('raw(deadbeef)#')).toBe(false);
    expect(checkDescriptorChecksum('raw(deadbeef)#89f8spx')).toBe(false);
    expect(checkDescriptorChecksum('raw(deadbeef)#89f8spxmx')).toBe(false);
    expect(checkDescriptorChecksum('raw(deedbeef)#89f8spxm')).toBe(false);
    expect(checkDescriptorChecksum('raw(deadbeef)##9f8spxm')).toBe(false);
    expect(checkDescriptorChecksum('')).toBe(false);
  });

  it('refuses a character outside the BIP-380 set', () => {
    expectCode(() => descriptorChecksum('raw(Ü)'), 'invalid-type', /BIP-380/);
    expectCode(() => descriptorChecksum(''), 'missing-value', /required/);
  });
});

describe('encodeOutputDescriptor', () => {
  const bip84 = xpubAt("m/84'/0'/0'");
  const bip49 = xpubAt("m/49'/0'/0'");
  const bip44 = xpubAt("m/44'/0'/0'");
  const bip86 = xpubAt("m/86'/0'/0'");

  it('writes a wpkh descriptor that checksums and uses the BIP-32 xpub', () => {
    const out = encodeOutputDescriptor({ xpub: bip84, kind: 'p2wpkh', chain: 0 });
    expect(out.script).toBe(`wpkh(${bip84}/0/*)`);
    expect(out.descriptor).toBe(`${out.script}#${descriptorChecksum(out.script)}`);
    expect(checkDescriptorChecksum(out.descriptor)).toBe(true);
    expect(out).toMatchObject({ kind: 'p2wpkh', network: 'mainnet', chain: 0, xpub: bip84 });
  });

  it('infers sh(wpkh) from a ypub and wpkh from a zpub', () => {
    const ypub = encodeSlip132(bip49, 'ypub');
    const wrapped = encodeOutputDescriptor({ xpub: ypub, chain: 0 });
    expect(wrapped.kind).toBe('p2sh-p2wpkh');
    expect(wrapped.script).toBe(`sh(wpkh(${bip49}/0/*))`);
    expect(wrapped.xpub).toBe(bip49);
    expect(wrapped.descriptor.startsWith('ypub')).toBe(false);
    expect(checkDescriptorChecksum(wrapped.descriptor)).toBe(true);

    const zpub = encodeSlip132(bip84, 'zpub');
    const native = encodeOutputDescriptor({ xpub: zpub, chain: 0 });
    expect(native.kind).toBe('p2wpkh');
    expect(native.script).toBe(`wpkh(${bip84}/0/*)`);
    expect(native.xpub).toBe(bip84);
  });

  it('encodes pkh, tr, and a chain-node wildcard', () => {
    expect(encodeOutputDescriptor({ xpub: bip44, kind: 'p2pkh', chain: 0 }).script).toBe(`pkh(${bip44}/0/*)`);
    expect(encodeOutputDescriptor({ xpub: bip86, kind: 'p2tr', chain: 1 }).script).toBe(`tr(${bip86}/1/*)`);
    const chainNode = HDKey.fromMasterSeed(mnemonicToSeedSync(ABANDON)).derive("m/84'/0'/0'/0").publicExtendedKey;
    expect(encodeOutputDescriptor({ xpub: chainNode, kind: 'p2wpkh' }).script).toBe(`wpkh(${chainNode}/*)`);
  });

  it('rejects a kind mismatch, a script-hash prefix, and bad options', () => {
    const zpub = encodeSlip132(bip84, 'zpub');
    expectCode(() => encodeOutputDescriptor({ xpub: zpub, kind: 'p2tr' }), 'mismatch', /zpub keys imply p2wpkh/);
    expectCode(
      () => encodeOutputDescriptor({ xpub: encodeSlip132(bip84, 'Zpub'), kind: 'p2wpkh' }),
      'invalid-type',
      /script-hash/
    );
    expectCode(() => encodeOutputDescriptor({ xpub: bip84 }), 'missing-value', /kind must be one of/);
    expectCode(() => encodeOutputDescriptor({ xpub: bip84, kind: 'p2wpkh', chain: 2 }), 'invalid-range', /chain/);
    expectCode(() => encodeOutputDescriptor(null as never), 'invalid-type', /must be an object/);
    const xprv = HDKey.fromMasterSeed(mnemonicToSeedSync(ABANDON)).privateExtendedKey;
    expectCode(() => encodeOutputDescriptor({ xpub: xprv, kind: 'p2wpkh' }), 'invalid-type', /xpub keys only/);
  });
});
