import { mnemonicToSeedSync } from '@scure/bip39';
import { HDKey } from '@scure/bip32';
import { describe, expect, it } from 'vitest';
import { InputError } from '../src/errors';
import { checkOwnedAddresses, MAX_OWNED_CHECK } from '../src/hd';

const ABANDON = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const bip84 = HDKey.fromMasterSeed(mnemonicToSeedSync(ABANDON)).derive("m/84'/0'/0'").publicExtendedKey;
const recv0 = 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu';
const recv1 = 'bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g';
const change0 = 'bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el';
const stranger = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';

describe('checkOwnedAddresses', () => {
  it('sorts owned, foreign and invalid addresses and counts them', () => {
    const out = checkOwnedAddresses({
      xpub: bip84,
      addresses: [recv1, stranger, 'not-an-address', change0],
      chain: 'both',
    });
    expect(out.owned).toBe(2);
    expect(out.foreign).toBe(1);
    expect(out.invalid).toBe(1);
    expect(out.entries.map((e) => e.status)).toEqual(['owned', 'foreign', 'invalid', 'owned']);
    expect(out.entries[0]).toMatchObject({ path: '0/1', type: 'p2wpkh', chain: 0 });
    expect(out.entries[3]).toMatchObject({ path: '1/0', chain: 1 });
    expect(out.entries[2].reason).toBeTruthy();
  });

  it('keeps the input order and lowercases segwit addresses', () => {
    const out = checkOwnedAddresses({ xpub: bip84, addresses: [' ' + recv0.toUpperCase() + ' '], chain: 0 });
    expect(out.entries[0]).toMatchObject({ address: recv0, status: 'owned', index: 0 });
    expect(out.entries[0].chain).toBe(0);
  });

  it('treats an address on the other chain as foreign when only one chain is scanned', () => {
    const out = checkOwnedAddresses({ xpub: bip84, addresses: [change0], chain: 0, limit: 10 });
    expect(out.entries[0]).toEqual({ address: change0, status: 'foreign' });
  });

  it('rejects bad requests', () => {
    expect(() => checkOwnedAddresses({ xpub: bip84, addresses: [] })).toThrow(/at least one address/);
    expect(() => checkOwnedAddresses({ xpub: bip84, addresses: 'x' as never })).toThrow(/addresses must be a list/);
    expect(() => checkOwnedAddresses({ xpub: bip84, addresses: Array(MAX_OWNED_CHECK + 1).fill(recv0) })).toThrow(/at most/);
    expect(() => checkOwnedAddresses({ xpub: bip84, addresses: [1 as never] })).toThrow(/must be a string/);
    const xprv = HDKey.fromMasterSeed(mnemonicToSeedSync(ABANDON)).privateExtendedKey;
    expect(() => checkOwnedAddresses({ xpub: xprv, addresses: ['bad'] })).toThrow(/xpub keys only/);
    expect(() => checkOwnedAddresses({ xpub: bip84, addresses: ['bad'], chain: 2 as never })).toThrow(/chain/);
    expect(() => checkOwnedAddresses({ xpub: bip84, addresses: ['bad'], limit: 0 })).toThrow(InputError);
  });
});
