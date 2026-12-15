import { mnemonicToSeedSync } from '@scure/bip39';
import { HDKey } from '@scure/bip32';
import { describe, expect, it } from 'vitest';
import { runDescriptor } from '../src/cli';
import { checkDescriptorChecksum, encodeSlip132 } from '../src/hd';

const ABANDON = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const bip84 = HDKey.fromMasterSeed(mnemonicToSeedSync(ABANDON)).derive("m/84'/0'/0'").publicExtendedKey;

describe('runDescriptor', () => {
  it('returns a checksummed wpkh descriptor', () => {
    const out = runDescriptor({ xpub: bip84, kind: 'p2wpkh', chain: 0 });
    expect(out.script).toBe(`wpkh(${bip84}/0/*)`);
    expect(checkDescriptorChecksum(out.descriptor)).toBe(true);
    expect(out.kind).toBe('p2wpkh');
  });

  it('infers the script type from a zpub', () => {
    const out = runDescriptor({ xpub: encodeSlip132(bip84, 'zpub'), chain: 0 });
    expect(out.kind).toBe('p2wpkh');
    expect(out.xpub).toBe(bip84);
    expect(out.descriptor.includes('zpub')).toBe(false);
  });
});
