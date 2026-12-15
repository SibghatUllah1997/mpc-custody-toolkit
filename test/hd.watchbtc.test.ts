import { mnemonicToSeedSync } from '@scure/bip39';
import { HDKey } from '@scure/bip32';
import { describe, expect, it } from 'vitest';
import { InputError } from '../src/errors';
import { BTC_WATCH_KINDS, btcAddressForKind, encodeSlip132, isBtcWatchKind, listBtcWatchAddresses } from '../src/hd';

const ABANDON = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

function accountXpub(path: string): string {
  const root = HDKey.fromMasterSeed(mnemonicToSeedSync(ABANDON));
  return root.derive(path).publicExtendedKey;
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

describe('listBtcWatchAddresses', () => {
  it('matches the BIP-44 first receive address', () => {
    const out = listBtcWatchAddresses({ xpub: accountXpub("m/44'/0'/0'"), kind: 'p2pkh', chain: 0, count: 1 });
    expect(out.addresses[0].address).toBe('1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA');
    expect(out.addresses[0].path).toBe('0/0');
  });

  it('matches the BIP-49 first receive address', () => {
    const out = listBtcWatchAddresses({ xpub: accountXpub("m/49'/0'/0'"), kind: 'p2sh-p2wpkh', chain: 0, count: 1 });
    expect(out.addresses[0].address).toBe('37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf');
  });

  it('matches the BIP-84 receive and change vectors', () => {
    const xpub = accountXpub("m/84'/0'/0'");
    const recv = listBtcWatchAddresses({ xpub, kind: 'p2wpkh', chain: 0, count: 2 });
    expect(recv.addresses.map((a) => a.address)).toEqual([
      'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu',
      'bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g',
    ]);
    const change = listBtcWatchAddresses({ xpub, kind: 'p2wpkh', chain: 1, count: 1 });
    expect(change.addresses[0].address).toBe('bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el');
  });

  it('matches the BIP-86 receive vectors', () => {
    const out = listBtcWatchAddresses({ xpub: accountXpub("m/86'/0'/0'"), kind: 'p2tr', chain: 0, count: 2 });
    expect(out.addresses.map((a) => a.address)).toEqual([
      'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr',
      'bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh',
    ]);
  });

  it('uses testnet prefixes when asked', () => {
    const out = listBtcWatchAddresses({ xpub: accountXpub("m/84'/0'/0'"), kind: 'p2wpkh', network: 'testnet', chain: 0, count: 1 });
    expect(out.network).toBe('testnet');
    expect(out.addresses[0].address.startsWith('tb1q')).toBe(true);
  });

  it('lists directly from a chain node and honours start', () => {
    const chainNode = HDKey.fromMasterSeed(mnemonicToSeedSync(ABANDON)).derive("m/84'/0'/0'/0").publicExtendedKey;
    const out = listBtcWatchAddresses({ xpub: chainNode, kind: 'p2wpkh', start: 1, count: 1 });
    expect(out.addresses[0].index).toBe(1);
    expect(out.addresses[0].path).toBe('1');
    expect(out.addresses[0].address).toBe('bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g');
    expect(out.chain).toBeUndefined();
  });

  it('lists the same addresses from a zpub as from the matching xpub', () => {
    const xpub = accountXpub("m/84'/0'/0'");
    const fromXpub = listBtcWatchAddresses({ xpub, kind: 'p2wpkh', chain: 0, count: 2 });
    const fromZpub = listBtcWatchAddresses({ xpub: encodeSlip132(xpub, 'zpub'), kind: 'p2wpkh', chain: 0, count: 2 });
    expect(fromZpub.addresses.map((a) => a.address)).toEqual(fromXpub.addresses.map((a) => a.address));
    expect(fromZpub.addresses[0].address).toBe('bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu');
  });

  it('infers p2wpkh from a zpub and p2sh-p2wpkh from a ypub when kind is omitted', () => {
    const zpub = encodeSlip132(accountXpub("m/84'/0'/0'"), 'zpub');
    const fromZpub = listBtcWatchAddresses({ xpub: zpub, chain: 0, count: 1 });
    expect(fromZpub.kind).toBe('p2wpkh');
    expect(fromZpub.network).toBe('mainnet');
    expect(fromZpub.addresses[0].address).toBe('bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu');

    const ypub = encodeSlip132(accountXpub("m/49'/0'/0'"), 'ypub');
    const fromYpub = listBtcWatchAddresses({ xpub: ypub, chain: 0, count: 1 });
    expect(fromYpub.kind).toBe('p2sh-p2wpkh');
    expect(fromYpub.addresses[0].address).toBe('37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf');
  });

  it('defaults a vpub to testnet prefixes', () => {
    const vpub = encodeSlip132(accountXpub("m/84'/0'/0'"), 'vpub');
    const out = listBtcWatchAddresses({ xpub: vpub, chain: 0, count: 1 });
    expect(out.kind).toBe('p2wpkh');
    expect(out.network).toBe('testnet');
    expect(out.addresses[0].address.startsWith('tb1q')).toBe(true);
  });

  it('refuses a kind or network that disagrees with the prefix', () => {
    const zpub = encodeSlip132(accountXpub("m/84'/0'/0'"), 'zpub');
    expectCode(() => listBtcWatchAddresses({ xpub: zpub, kind: 'p2tr', chain: 0 }), 'mismatch', /zpub keys imply p2wpkh/);
    expectCode(
      () => listBtcWatchAddresses({ xpub: zpub, network: 'testnet', chain: 0 }),
      'mismatch',
      /zpub keys are for mainnet/
    );
    const scriptHash = encodeSlip132(accountXpub("m/84'/0'/0'"), 'Zpub');
    expectCode(() => listBtcWatchAddresses({ xpub: scriptHash, kind: 'p2wpkh' }), 'invalid-type', /script-hash/);
    expectCode(() => listBtcWatchAddresses({ xpub: accountXpub("m/84'/0'/0'") }), 'missing-value', /kind must be one of/);
  });

  it('rejects a bad kind, network, private key and hardened index', () => {
    const xpub = accountXpub("m/84'/0'/0'");
    expectCode(() => listBtcWatchAddresses({ xpub, kind: 'p2wsh' as never }), 'invalid-type', /kind must be one of/);
    expectCode(() => listBtcWatchAddresses({ xpub, kind: 'p2wpkh', network: 'regtest' as never }), 'invalid-type', /network/);
    const xprv = HDKey.fromMasterSeed(mnemonicToSeedSync(ABANDON)).privateExtendedKey;
    expectCode(() => listBtcWatchAddresses({ xpub: xprv, kind: 'p2wpkh' }), 'invalid-type', /xpub keys only/);
    expectCode(() => listBtcWatchAddresses({ xpub, kind: 'p2wpkh', start: 0x80000000 }), 'invalid-range', /start/);
  });
});

describe('btc watch kinds', () => {
  it('knows its four kinds', () => {
    expect([...BTC_WATCH_KINDS]).toEqual(['p2pkh', 'p2sh-p2wpkh', 'p2wpkh', 'p2tr']);
    expect(isBtcWatchKind('p2tr')).toBe(true);
    expect(isBtcWatchKind('p2wsh')).toBe(false);
  });

  it('encodes the generator key in every form', () => {
    const key = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
    expect(btcAddressForKind(key, 'p2pkh', 'mainnet')).toBe('1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH');
    expect(btcAddressForKind(key, 'p2sh-p2wpkh', 'mainnet')).toBe('3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN');
    expect(btcAddressForKind(key, 'p2wpkh', 'mainnet')).toBe('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
  });
});
