import { mnemonicToSeedSync } from '@scure/bip39';
import { HDKey } from '@scure/bip32';
import { describe, expect, it } from 'vitest';
import { InputError } from '../src/errors';
import { DEFAULT_FIND_LIMIT, MAX_FIND_LIMIT, encodeSlip132, findBtcAddress } from '../src/hd';

const ABANDON = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

function xpubAt(path: string): string {
  return HDKey.fromMasterSeed(mnemonicToSeedSync(ABANDON)).derive(path).publicExtendedKey;
}

describe('findBtcAddress', () => {
  const bip84 = xpubAt("m/84'/0'/0'");

  it('finds a native segwit receive address and reports its path', () => {
    const out = findBtcAddress({ xpub: bip84, address: 'bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g', chain: 'both' });
    expect(out).toMatchObject({ found: true, chain: 0, index: 1, path: '0/1', type: 'p2wpkh', network: 'mainnet', scanned: 2 });
    expect(out.publicKey).toMatch(/^0[23][0-9a-f]{64}$/);
  });

  it('finds the change chain when asked to scan both', () => {
    const out = findBtcAddress({ xpub: bip84, address: 'bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el', chain: 'both' });
    expect(out).toMatchObject({ found: true, chain: 1, index: 0, path: '1/0' });
    expect(out.scanned).toBe(DEFAULT_FIND_LIMIT + 1);
  });

  it('only looks at the chain it is told to', () => {
    const out = findBtcAddress({ xpub: bip84, address: 'bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el', chain: 0, limit: 5 });
    expect(out).toEqual({ found: false, scanned: 5 });
  });

  it('finds legacy, wrapped and taproot forms too', () => {
    expect(findBtcAddress({ xpub: xpubAt("m/44'/0'/0'"), address: '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA', chain: 0 })).toMatchObject({
      found: true,
      type: 'p2pkh',
      path: '0/0',
    });
    expect(findBtcAddress({ xpub: xpubAt("m/49'/0'/0'"), address: '37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf', chain: 0 })).toMatchObject({
      found: true,
      type: 'p2sh-p2wpkh',
    });
    expect(
      findBtcAddress({ xpub: xpubAt("m/86'/0'/0'"), address: 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr', chain: 0 })
    ).toMatchObject({ found: true, type: 'p2tr' });
  });

  it('works from a chain node and honours start', () => {
    const node = xpubAt("m/84'/0'/0'/0");
    const address = 'bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g';
    expect(findBtcAddress({ xpub: node, address })).toMatchObject({ found: true, index: 1, path: '1' });
    expect(findBtcAddress({ xpub: node, address, start: 2, limit: 10 }).found).toBe(false);
  });

  it('finds an address from a zpub', () => {
    const zpub = encodeSlip132(bip84, 'zpub');
    const out = findBtcAddress({ xpub: zpub, address: 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu', chain: 0 });
    expect(out).toMatchObject({ found: true, index: 0, path: '0/0', type: 'p2wpkh' });
  });

  it('accepts an upper-case bech32 address', () => {
    const out = findBtcAddress({ xpub: bip84, address: 'BC1QCR8TE4KR609GCAWUTMRZA0J4XV80JY8Z306FYU', chain: 0 });
    expect(out).toMatchObject({ found: true, index: 0 });
  });

  it('gives up straight away on a script-hash address', () => {
    const p2wsh = 'bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3';
    expect(findBtcAddress({ xpub: bip84, address: p2wsh, chain: 'both' })).toEqual({ found: false, scanned: 1 });
  });

  it('rejects bad input', () => {
    expect(() => findBtcAddress({ xpub: bip84, address: 'not-an-address', chain: 0 })).toThrow(InputError);
    expect(() => findBtcAddress({ xpub: bip84, address: '', chain: 0 })).toThrow(/address is required/);
    expect(() => findBtcAddress({ xpub: bip84, address: 'bc1q', limit: MAX_FIND_LIMIT + 1 })).toThrow(/limit/);
    expect(() => findBtcAddress({ xpub: bip84, address: 'bc1q', chain: 2 as never })).toThrow(/chain/);
  });
});
