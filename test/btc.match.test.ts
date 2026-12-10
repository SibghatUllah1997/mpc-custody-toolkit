import { describe, expect, it } from 'vitest';
import {
  addressMatchesPublicKey,
  encodeP2sh,
  encodeP2wpkh,
  publicKeyToP2pkh,
  publicKeyToP2shP2wpkh,
  publicKeyToP2tr,
  publicKeyToP2wpkh,
} from '../src/btc';
import { generateKeyPair } from '../src/crypto/secp256k1';
import { InputError } from '../src/errors';
import { bytesToHex } from '../src/utils/bytes';

const KEY_ONE = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';

describe('addressMatchesPublicKey', () => {
  it('matches every address type the key can produce, on both networks', () => {
    const key = bytesToHex(generateKeyPair().publicKey);
    for (const network of ['mainnet', 'testnet'] as const) {
      expect(addressMatchesPublicKey(publicKeyToP2pkh(key, network), key)).toEqual({ matches: true, network, type: 'p2pkh' });
      expect(addressMatchesPublicKey(publicKeyToP2wpkh(key, network), key)).toEqual({ matches: true, network, type: 'p2wpkh' });
      expect(addressMatchesPublicKey(publicKeyToP2tr(key, network), key)).toEqual({ matches: true, network, type: 'p2tr' });
      expect(addressMatchesPublicKey(publicKeyToP2shP2wpkh(key, network), key)).toEqual({
        matches: true,
        network,
        type: 'p2sh-p2wpkh',
      });
    }
  });

  it('accepts the key as bytes and a pasted address with spaces or upper case', () => {
    const pair = generateKeyPair();
    const addr = publicKeyToP2wpkh(pair.publicKey);
    expect(addressMatchesPublicKey(`  ${addr.toUpperCase()} `, pair.publicKey).matches).toBe(true);
  });

  it('says no for another key, whatever the script type', () => {
    const other = bytesToHex(generateKeyPair().publicKey);
    for (const addr of [
      publicKeyToP2pkh(KEY_ONE),
      publicKeyToP2wpkh(KEY_ONE),
      publicKeyToP2tr(KEY_ONE),
      publicKeyToP2shP2wpkh(KEY_ONE),
    ]) {
      const res = addressMatchesPublicKey(addr, other);
      expect(res.matches).toBe(false);
      expect(res.reason).toBeTruthy();
    }
  });

  it('never matches a P2WSH or arbitrary script-hash address', () => {
    const hash = Uint8Array.from({ length: 20 }, (_, i) => i + 1);
    const p2sh = addressMatchesPublicKey(encodeP2sh(hash), KEY_ONE);
    expect(p2sh).toMatchObject({ matches: false, type: 'p2sh' });
    const p2wsh = 'bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3';
    expect(addressMatchesPublicKey(p2wsh, KEY_ONE)).toMatchObject({ matches: false, type: 'p2wsh' });
  });

  it('does not match the same key on the other network', () => {
    const res = addressMatchesPublicKey(encodeP2wpkh(new Uint8Array(20), 'testnet'), KEY_ONE);
    expect(res).toMatchObject({ matches: false, network: 'testnet' });
  });

  it('throws on a bad address or a bad key instead of answering no', () => {
    expect(() => addressMatchesPublicKey('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb', KEY_ONE)).toThrow(InputError);
    expect(() => addressMatchesPublicKey(publicKeyToP2wpkh(KEY_ONE), '04' + '11'.repeat(32))).toThrow(InputError);
  });
});
