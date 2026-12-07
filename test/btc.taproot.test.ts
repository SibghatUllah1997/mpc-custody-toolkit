import { HDKey } from '@scure/bip32';
import { mnemonicToSeedSync } from '@scure/bip39';
import { describe, expect, it } from 'vitest';
import {
  P2TR_PROGRAM_BYTES,
  P2TR_WITNESS_VERSION,
  encodeP2tr,
  publicKeyToP2tr,
  taprootOutputKey,
} from '../src/btc';
import { InputError } from '../src/errors';
import { bytesToHex, hexToBytes } from '../src/utils/bytes';

// BIP-86 test vector: the "abandon ... about" mnemonic, first receive address.
const BIP86_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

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

function bip86Key(path: string): Uint8Array {
  const key = HDKey.fromMasterSeed(mnemonicToSeedSync(BIP86_MNEMONIC)).derive(path);
  if (!key.publicKey) throw new Error('no public key');
  return key.publicKey;
}

describe('taprootOutputKey', () => {
  it('matches the BIP-86 first receive output key', () => {
    const pub = bip86Key("m/86'/0'/0'/0/0");
    expect(bytesToHex(pub.slice(1))).toBe(
      'cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115'
    );
    expect(bytesToHex(taprootOutputKey(pub))).toBe(
      'a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c'
    );
  });

  it('ignores the Y parity of the internal key', () => {
    const pub = bip86Key("m/86'/0'/0'/0/0");
    const flipped = new Uint8Array(pub);
    flipped[0] = pub[0] === 0x02 ? 0x03 : 0x02;
    expect(bytesToHex(taprootOutputKey(flipped))).toBe(bytesToHex(taprootOutputKey(pub)));
  });

  it('accepts hex and rejects something that is not a compressed point', () => {
    const pub = bip86Key("m/86'/0'/0'/0/0");
    expect(bytesToHex(taprootOutputKey(bytesToHex(pub)))).toBe(bytesToHex(taprootOutputKey(pub)));
    expectCode(() => taprootOutputKey('02' + '00'.repeat(32)), 'invalid-range', /compressed secp256k1/);
    expectCode(() => taprootOutputKey('aa'), 'invalid-length', /expected 33 bytes/);
  });
});

describe('encodeP2tr', () => {
  it('encodes the BIP-86 output key as a bech32m address', () => {
    const program = hexToBytes('a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c');
    expect(program).toHaveLength(P2TR_PROGRAM_BYTES);
    expect(P2TR_WITNESS_VERSION).toBe(1);
    expect(encodeP2tr(program)).toBe(
      'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr'
    );
    expect(encodeP2tr(program, 'testnet').startsWith('tb1p')).toBe(true);
  });

  it('rejects a program that is not 32 bytes', () => {
    expectCode(() => encodeP2tr(new Uint8Array(20)), 'invalid-length', /32 bytes/);
    expectCode(() => encodeP2tr(1 as never), 'invalid-type', /bytes/);
  });
});

describe('publicKeyToP2tr', () => {
  it('derives the BIP-86 address from the account public key', () => {
    const pub = bip86Key("m/86'/0'/0'/0/0");
    expect(publicKeyToP2tr(pub)).toBe('bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr');
    expect(publicKeyToP2tr(bytesToHex(pub))).toBe(publicKeyToP2tr(pub));
    expect(publicKeyToP2tr(pub, 'testnet')).toMatch(/^tb1p[02-9ac-hj-np-z]{58}$/);
  });
});
