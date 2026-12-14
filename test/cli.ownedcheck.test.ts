import { mnemonicToSeedSync } from '@scure/bip39';
import { HDKey } from '@scure/bip32';
import { describe, expect, it } from 'vitest';
import { parseAddressList, runOwnedCheck } from '../src/cli';

const ABANDON = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const bip84 = HDKey.fromMasterSeed(mnemonicToSeedSync(ABANDON)).derive("m/84'/0'/0'").publicExtendedKey;
const recv0 = 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu';
const recv1 = 'bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g';

describe('parseAddressList', () => {
  it('splits on commas, spaces and newlines', () => {
    expect(parseAddressList(` ${recv0}, ${recv1}\n1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH,, `)).toEqual([
      recv0,
      recv1,
      '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH',
    ]);
  });

  it('refuses an empty list', () => {
    expect(() => parseAddressList(' , ,')).toThrow(/at least one address/);
    expect(() => parseAddressList(undefined as never)).toThrow(/comma-separated/);
  });
});

describe('runOwnedCheck', () => {
  it('reports counts for a mixed list', () => {
    const out = runOwnedCheck({ xpub: bip84, addresses: parseAddressList(`${recv0},${recv1},1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH`), chain: 0 });
    expect(out).toMatchObject({ owned: 2, foreign: 1, invalid: 0 });
  });
});
