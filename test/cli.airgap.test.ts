import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { describe, expect, it } from 'vitest';
import {
  parseAirgapRequestArgs,
  parseAirgapSignArgs,
  parseArgs,
  parsePolicyExportArgs,
  runAirgapRequest,
  runAirgapSign,
  runAirgapVerify,
  runPolicyExport,
} from '../src/cli';
import { AIRGAP_RESPONSE_TYPE, airgapChecksum } from '../src/airgap';
import { generateKeyPair } from '../src/crypto/secp256k1';
import { InputError } from '../src/errors';
import { readSpendLog, type Policy } from '../src/policy';
import { renderCliError } from '../src/ux/errors';
import { bytesToHex } from '../src/utils/bytes';

const signer = generateKeyPair();
const other = generateKeyPair();
const pub = bytesToHex(signer.publicKey);

function workdir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'airgap-'));
  writeFileSync(join(dir, 'signer.key'), `${bytesToHex(signer.privateKey)}\n`);
  writeFileSync(join(dir, 'other.key'), bytesToHex(other.privateKey));
  return dir;
}

async function expectCode(p: Promise<unknown>, code: InputError['code'], pattern: RegExp): Promise<void> {
  const err = await p.then(
    () => undefined,
    (e: unknown) => e
  );
  expect(err).toBeInstanceOf(InputError);
  expect((err as InputError).code).toBe(code);
  expect((err as InputError).message).toMatch(pattern);
}

async function makeRequest(dir: string) {
  return runAirgapRequest(
    parseAirgapRequestArgs(
      parseArgs(['airgap-request', '--pubkey', pub, '--from', 'aa11', '--to', 'bb22', '--value', '250', '--asset', 'ETH', '--out', join(dir, 'req.json')])
    )
  );
}

describe('airgap CLI flow', () => {
  it('request -> sign -> verify', async () => {
    const dir = workdir();
    const req = await makeRequest(dir);
    expect(req).toMatchObject({ ok: true, kind: 'transaction', publicKey: pub });

    const shown: string[] = [];
    const asked: string[] = [];
    const signed = await runAirgapSign(
      parseAirgapSignArgs(parseArgs(['airgap-sign', '--request', join(dir, 'req.json'), '--key-file', join(dir, 'signer.key'), '--out', join(dir, 'res.json')])),
      { show: (t) => shown.push(t), confirm: async (q) => (asked.push(q), ' Y ') }
    );
    expect(signed.requestId).toBe(req.id);
    expect(asked).toEqual(['Sign this request? [y/N] ']);
    expect(shown[0]).toContain('250 ETH');
    expect(shown[0]).toContain(req.id);
    expect(readFileSync(join(dir, 'res.json'), 'utf8')).not.toContain(bytesToHex(signer.privateKey));

    const report = await runAirgapVerify({ request: join(dir, 'req.json'), response: join(dir, 'res.json') });
    expect(report).toMatchObject({ ok: true, requestId: req.id, codes: [] });
  });

  it('accepts a raw digest request', async () => {
    const dir = workdir();
    const out = await runAirgapRequest(
      parseAirgapRequestArgs(parseArgs(['airgap-request', '--pubkey', pub, '--digest', '0x' + 'cd'.repeat(32), '--note', 'test sweep', '--out', join(dir, 'd.json')]))
    );
    expect(out).toMatchObject({ kind: 'digest', digest: 'cd'.repeat(32) });
  });

  it('never overwrites request or response files', async () => {
    const dir = workdir();
    await makeRequest(dir);
    await expect(makeRequest(dir)).rejects.toThrow(/EEXIST/);
    const sign = parseAirgapSignArgs(parseArgs(['airgap-sign', '--request', join(dir, 'req.json'), '--key-file', join(dir, 'signer.key'), '--out', join(dir, 'req.json'), '--yes']));
    await expect(runAirgapSign(sign, { show: () => {} })).rejects.toThrow(/already exists/);
  });

  it('needs a yes, and stops on anything else', async () => {
    const dir = workdir();
    await makeRequest(dir);
    const sign = parseAirgapSignArgs(parseArgs(['airgap-sign', '--request', join(dir, 'req.json'), '--key-file', join(dir, 'signer.key'), '--out', join(dir, 'res.json')]));
    await expectCode(runAirgapSign(sign, { show: () => {} }), 'missing-value', /needs --yes/);
    await expectCode(runAirgapSign(sign, { show: () => {}, confirm: async () => 'n' }), 'mismatch', /cancelled/);
    await expectCode(runAirgapSign(sign, { show: () => {}, confirm: async () => '' }), 'mismatch', /cancelled/);
    expect(() => readFileSync(join(dir, 'res.json'))).toThrow(/ENOENT/);
    const signed = await runAirgapSign({ ...sign, yes: true }, { show: () => {} });
    expect(signed.ok).toBe(true);
  });

  it('refuses the wrong key file without writing a response', async () => {
    const dir = workdir();
    await makeRequest(dir);
    const sign = parseAirgapSignArgs(parseArgs(['airgap-sign', '--request', join(dir, 'req.json'), '--key-file', join(dir, 'other.key'), '--out', join(dir, 'res.json'), '--yes']));
    await expectCode(runAirgapSign(sign, { show: () => {} }), 'mismatch', /does not match the request public key/);
    expect(() => readFileSync(join(dir, 'res.json'))).toThrow(/ENOENT/);
  });

  it('reports a response that does not belong to the request', async () => {
    const dir = workdir();
    await makeRequest(dir);
    await runAirgapSign(
      parseAirgapSignArgs(parseArgs(['airgap-sign', '--request', join(dir, 'req.json'), '--key-file', join(dir, 'signer.key'), '--out', join(dir, 'res.json'), '--yes'])),
      { show: () => {} }
    );
    const doc = JSON.parse(readFileSync(join(dir, 'res.json'), 'utf8'));
    doc.digest = '00'.repeat(32);
    doc.checksum = airgapChecksum(AIRGAP_RESPONSE_TYPE, doc);
    writeFileSync(join(dir, 'bad.json'), JSON.stringify(doc));
    const report = await runAirgapVerify({ request: join(dir, 'req.json'), response: join(dir, 'bad.json') });
    expect(report.ok).toBe(false);
    expect(report.codes).toEqual(['digest-mismatch']);
  });
});

describe('airgap argument parsing', () => {
  it('rejects private keys on argv with a hint', () => {
    for (const flag of ['--key', '--private-key', '--secret']) {
      let err: unknown;
      try {
        parseAirgapSignArgs(parseArgs(['airgap-sign', flag, 'ab'.repeat(32), '--request', 'r', '--key-file', 'k', '--out', 'o']));
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(InputError);
      expect(renderCliError(err, { json: false, color: false })).toMatch(/--key-file/);
    }
  });

  it('requires the files it reads and writes', () => {
    expect(() => parseAirgapSignArgs(parseArgs(['airgap-sign', '--key-file', 'k', '--out', 'o']))).toThrow(/--request/);
    expect(() => parseAirgapSignArgs(parseArgs(['airgap-sign', '--request', 'r', '--out', 'o']))).toThrow(/--key-file/);
    expect(() => parseAirgapRequestArgs(parseArgs(['airgap-request', '--pubkey', pub, '--digest', 'ab']))).toThrow(/--out/);
    expect(() => parseAirgapRequestArgs(parseArgs(['airgap-request', '--digest', 'ab', '--out', 'o']))).toThrow(/--pubkey/);
    expect(() =>
      parseAirgapSignArgs(
        parseArgs(['airgap-sign', '--request', 'r', '--key-file', 'k', '--out', 'o', '--policy-snapshot', 's.json'])
      )
    ).toThrow(/both --policy-snapshot and --policy-pubkey/);
  });

  it('wants exactly one payload source', () => {
    const base = ['airgap-request', '--pubkey', pub, '--out', 'o'];
    expect(() => parseAirgapRequestArgs(parseArgs(base))).toThrow(/exactly one/);
    expect(() => parseAirgapRequestArgs(parseArgs([...base, '--digest', 'ab'.repeat(32), '--tx', '{"from":"aa","to":"bb","value":"1"}']))).toThrow(/exactly one/);
    expect(() => parseAirgapRequestArgs(parseArgs([...base, '--from', 'aa', '--value', '1']))).toThrow(/--from, --to, and --value together/);
  });

  it('rejects --ttl and --expires together', () => {
    expect(() =>
      parseAirgapRequestArgs(
        parseArgs(['airgap-request', '--pubkey', pub, '--digest', 'ab'.repeat(32), '--out', 'o', '--ttl', '1h', '--expires', '2026-11-21T08:00:00Z'])
      )
    ).toThrow(/only one of --ttl or --expires/);
  });
});

describe('airgap request expiry', () => {
  const now = new Date('2026-11-21T07:00:00.000Z');

  it('writes expiresAt from --ttl against a fixed now', async () => {
    const dir = workdir();
    const out = await runAirgapRequest(
      parseAirgapRequestArgs(
        parseArgs(['airgap-request', '--pubkey', pub, '--from', 'aa11', '--to', 'bb22', '--value', '250', '--ttl', '1h', '--out', join(dir, 'req.json')])
      ),
      { now }
    );
    expect(out.expiresAt).toBe('2026-11-21T08:00:00.000Z');
    expect(JSON.parse(readFileSync(join(dir, 'req.json'), 'utf8')).expiresAt).toBe('2026-11-21T08:00:00.000Z');
  });

  it('refuses to create a request whose --expires is already past', async () => {
    const dir = workdir();
    await expectCode(
      runAirgapRequest(
        parseAirgapRequestArgs(
          parseArgs([
            'airgap-request',
            '--pubkey',
            pub,
            '--digest',
            'cd'.repeat(32),
            '--expires',
            '2026-11-21T06:00:00Z',
            '--out',
            join(dir, 'old.json'),
          ])
        ),
        { now }
      ),
      'expired',
      /has passed/
    );
  });

  it('refuses to sign or verify after the deadline', async () => {
    const dir = workdir();
    await runAirgapRequest(
      parseAirgapRequestArgs(
        parseArgs(['airgap-request', '--pubkey', pub, '--from', 'aa11', '--to', 'bb22', '--value', '250', '--ttl', '1h', '--out', join(dir, 'req.json')])
      ),
      { now }
    );
    await expectCode(
      runAirgapSign(
        parseAirgapSignArgs(
          parseArgs(['airgap-sign', '--request', join(dir, 'req.json'), '--key-file', join(dir, 'signer.key'), '--out', join(dir, 'res.json'), '--yes'])
        ),
        { show: () => {}, now: new Date('2026-11-21T08:00:00.000Z') }
      ),
      'expired',
      /has passed/
    );
    const signed = await runAirgapSign(
      parseAirgapSignArgs(
        parseArgs(['airgap-sign', '--request', join(dir, 'req.json'), '--key-file', join(dir, 'signer.key'), '--out', join(dir, 'res.json'), '--yes'])
      ),
      { show: () => {}, now }
    );
    expect(signed.ok).toBe(true);
    const late = await runAirgapVerify(
      { request: join(dir, 'req.json'), response: join(dir, 'res.json') },
      { now: new Date('2026-11-21T09:00:00.000Z') }
    );
    expect(late).toMatchObject({ ok: false, codes: ['expired'] });
  });
});

describe('airgap spent-request log', () => {
  it('records a signed id and refuses a second signature', async () => {
    const dir = workdir();
    await makeRequest(dir);
    const spent = join(dir, 'spent.jsonl');
    const first = await runAirgapSign(
      parseAirgapSignArgs(
        parseArgs([
          'airgap-sign',
          '--request',
          join(dir, 'req.json'),
          '--key-file',
          join(dir, 'signer.key'),
          '--out',
          join(dir, 'res.json'),
          '--spent-log',
          spent,
          '--yes',
        ])
      ),
      { show: () => {} }
    );
    expect(first.ok).toBe(true);
    expect(readFileSync(spent, 'utf8')).toContain(first.requestId);
    await expectCode(
      runAirgapSign(
        parseAirgapSignArgs(
          parseArgs([
            'airgap-sign',
            '--request',
            join(dir, 'req.json'),
            '--key-file',
            join(dir, 'signer.key'),
            '--out',
            join(dir, 'res2.json'),
            '--spent-log',
            spent,
            '--yes',
          ])
        ),
        { show: () => {} }
      ),
      'duplicate',
      /already signed/
    );
    expect(() => readFileSync(join(dir, 'res2.json'))).toThrow(/ENOENT/);
  });
});

describe('airgap-sign policy snapshot', () => {
  const vault: Policy = {
    id: 'vault-main',
    name: 'Main vault',
    signers: [{ id: 'alice' }, { id: 'bob' }],
    threshold: 2,
    limits: [{ asset: 'ETH', maxValue: '1000', allowTo: ['bb22'] }],
  };

  it('shows the policy and signs when the transfer is within limits', async () => {
    const dir = workdir();
    const policyKeys = generateKeyPair();
    writeFileSync(join(dir, 'policy.json'), JSON.stringify(vault));
    writeFileSync(join(dir, 'policy.key'), bytesToHex(policyKeys.privateKey) + '\n');
    await runPolicyExport(
      parsePolicyExportArgs(
        parseArgs([
          'policy-export',
          '--policy',
          join(dir, 'policy.json'),
          '--key-file',
          join(dir, 'policy.key'),
          '--out',
          join(dir, 'snap.json'),
        ])
      ),
      { now: new Date('2026-11-24T08:00:00.000Z') }
    );
    await makeRequest(dir);
    const shown: string[] = [];
    const signed = await runAirgapSign(
      parseAirgapSignArgs(
        parseArgs([
          'airgap-sign',
          '--request',
          join(dir, 'req.json'),
          '--key-file',
          join(dir, 'signer.key'),
          '--out',
          join(dir, 'res.json'),
          '--policy-snapshot',
          join(dir, 'snap.json'),
          '--policy-pubkey',
          bytesToHex(policyKeys.publicKey),
          '--yes',
        ])
      ),
      { show: (t) => shown.push(t), now: new Date('2026-11-24T08:00:00.000Z') }
    );
    expect(signed.ok).toBe(true);
    expect(shown[0]).toContain('vault-main');
    expect(shown[0]).toContain('Main vault');
  });

  it('refuses a transfer the snapshot does not allow', async () => {
    const dir = workdir();
    const policyKeys = generateKeyPair();
    writeFileSync(join(dir, 'policy.json'), JSON.stringify(vault));
    writeFileSync(join(dir, 'policy.key'), bytesToHex(policyKeys.privateKey) + '\n');
    await runPolicyExport(
      parsePolicyExportArgs(
        parseArgs([
          'policy-export',
          '--policy',
          join(dir, 'policy.json'),
          '--key-file',
          join(dir, 'policy.key'),
          '--out',
          join(dir, 'snap.json'),
        ])
      ),
      { now: new Date('2026-11-24T08:00:00.000Z') }
    );
    await runAirgapRequest(
      parseAirgapRequestArgs(
        parseArgs([
          'airgap-request',
          '--pubkey',
          pub,
          '--from',
          'aa11',
          '--to',
          'cc33',
          '--value',
          '250',
          '--asset',
          'ETH',
          '--out',
          join(dir, 'req.json'),
        ])
      )
    );
    await expectCode(
      runAirgapSign(
        parseAirgapSignArgs(
          parseArgs([
            'airgap-sign',
            '--request',
            join(dir, 'req.json'),
            '--key-file',
            join(dir, 'signer.key'),
            '--out',
            join(dir, 'res.json'),
            '--policy-snapshot',
            join(dir, 'snap.json'),
            '--policy-pubkey',
            bytesToHex(policyKeys.publicKey),
            '--yes',
          ])
        ),
        { show: () => {}, now: new Date('2026-11-24T08:00:00.000Z') }
      ),
      'mismatch',
      /not allowed/
    );
    expect(() => readFileSync(join(dir, 'res.json'))).toThrow(/ENOENT/);
  });

  it('binds the request to a snapshot digest and refuses a swapped snapshot', async () => {
    const dir = workdir();
    const policyKeys = generateKeyPair();
    writeFileSync(join(dir, 'policy.json'), JSON.stringify(vault));
    writeFileSync(join(dir, 'policy.key'), bytesToHex(policyKeys.privateKey) + '\n');
    const exported = await runPolicyExport(
      parsePolicyExportArgs(
        parseArgs([
          'policy-export',
          '--policy',
          join(dir, 'policy.json'),
          '--key-file',
          join(dir, 'policy.key'),
          '--out',
          join(dir, 'snap.json'),
        ])
      ),
      { now: new Date('2026-11-24T08:00:00.000Z') }
    );
    const looser: Policy = { ...vault, id: 'vault-open', name: 'Open vault', limits: [{ asset: 'ETH', maxValue: '1000' }] };
    writeFileSync(join(dir, 'loose.json'), JSON.stringify(looser));
    await runPolicyExport(
      parsePolicyExportArgs(
        parseArgs([
          'policy-export',
          '--policy',
          join(dir, 'loose.json'),
          '--key-file',
          join(dir, 'policy.key'),
          '--out',
          join(dir, 'other.json'),
        ])
      ),
      { now: new Date('2026-11-24T08:00:00.000Z') }
    );
    const req = await runAirgapRequest(
      parseAirgapRequestArgs(
        parseArgs([
          'airgap-request',
          '--pubkey',
          pub,
          '--from',
          'aa11',
          '--to',
          'bb22',
          '--value',
          '250',
          '--asset',
          'ETH',
          '--policy-snapshot',
          join(dir, 'snap.json'),
          '--out',
          join(dir, 'req.json'),
        ])
      ),
      { now: new Date('2026-11-24T08:00:00.000Z') }
    );
    expect(req.policyDigest).toBe(exported.digest);
    expect(JSON.parse(readFileSync(join(dir, 'req.json'), 'utf8')).policyDigest).toBe(exported.digest);

    await expectCode(
      runAirgapSign(
        parseAirgapSignArgs(
          parseArgs([
            'airgap-sign',
            '--request',
            join(dir, 'req.json'),
            '--key-file',
            join(dir, 'signer.key'),
            '--out',
            join(dir, 'res.json'),
            '--yes',
          ])
        ),
        { show: () => {}, now: new Date('2026-11-24T08:00:00.000Z') }
      ),
      'missing-value',
      /bound to a policy snapshot/
    );
    await expectCode(
      runAirgapSign(
        parseAirgapSignArgs(
          parseArgs([
            'airgap-sign',
            '--request',
            join(dir, 'req.json'),
            '--key-file',
            join(dir, 'signer.key'),
            '--out',
            join(dir, 'res.json'),
            '--policy-snapshot',
            join(dir, 'other.json'),
            '--policy-pubkey',
            bytesToHex(policyKeys.publicKey),
            '--yes',
          ])
        ),
        { show: () => {}, now: new Date('2026-11-24T08:00:00.000Z') }
      ),
      'mismatch',
      /does not match the request/
    );
    expect(() => readFileSync(join(dir, 'res.json'))).toThrow(/ENOENT/);

    const shown: string[] = [];
    const signed = await runAirgapSign(
      parseAirgapSignArgs(
        parseArgs([
          'airgap-sign',
          '--request',
          join(dir, 'req.json'),
          '--key-file',
          join(dir, 'signer.key'),
          '--out',
          join(dir, 'res.json'),
          '--policy-snapshot',
          join(dir, 'snap.json'),
          '--policy-pubkey',
          bytesToHex(policyKeys.publicKey),
          '--yes',
        ])
      ),
      { show: (text) => shown.push(text), now: new Date('2026-11-24T08:00:00.000Z') }
    );
    expect(signed.ok).toBe(true);
    expect(shown[0]).toContain(exported.digest);
    expect(shown[0]).toContain('vault-main');
  });

  it('accepts --policy-digest and rejects passing both bind flags', async () => {
    const dir = workdir();
    const digest = 'ab'.repeat(32);
    const req = await runAirgapRequest(
      parseAirgapRequestArgs(
        parseArgs([
          'airgap-request',
          '--pubkey',
          pub,
          '--digest',
          '11'.repeat(32),
          '--policy-digest',
          `0x${digest}`,
          '--out',
          join(dir, 'req.json'),
        ])
      )
    );
    expect(req.policyDigest).toBe(digest);
    expect(() =>
      parseAirgapRequestArgs(
        parseArgs([
          'airgap-request',
          '--pubkey',
          pub,
          '--digest',
          '11'.repeat(32),
          '--policy-snapshot',
          join(dir, 'snap.json'),
          '--policy-digest',
          digest,
          '--out',
          join(dir, 'other.json'),
        ])
      )
    ).toThrow(/only one of --policy-snapshot or --policy-digest/);
  });

});

describe('airgap-sign with a rolling window', () => {
  const at = new Date('2026-12-31T08:00:00.000Z');
  const vault: Policy = {
    id: 'vault-main',
    name: 'Main vault',
    signers: [{ id: 'alice' }, { id: 'bob' }],
    threshold: 2,
    limits: [{ asset: 'ETH', maxValue: '300', windowSeconds: 3600, maxWindowValue: '600' }],
  };

  async function setup() {
    const dir = workdir();
    const policyKeys = generateKeyPair();
    const path = (name: string) => join(dir, name);
    writeFileSync(path('policy.json'), JSON.stringify(vault));
    writeFileSync(path('policy.key'), bytesToHex(policyKeys.privateKey));
    await runPolicyExport(
      parsePolicyExportArgs(
        parseArgs(['policy-export', '--policy', path('policy.json'), '--key-file', path('policy.key'), '--out', path('snap.json')])
      ),
      { now: at }
    );
    const request = (name: string, ...extra: string[]) =>
      runAirgapRequest(
        parseAirgapRequestArgs(
          parseArgs([
            'airgap-request', '--pubkey', pub, '--from', 'aa11', '--to', 'bb22', '--value', '250', '--asset', 'ETH',
            '--out', path(`${name}.req`), ...extra,
          ])
        ),
        { now: at }
      );
    const sign = (name: string, extra: string[], io: Parameters<typeof runAirgapSign>[1] = {}) =>
      runAirgapSign(
        parseAirgapSignArgs(
          parseArgs([
            'airgap-sign', '--request', path(`${name}.req`), '--key-file', path('signer.key'), '--out', path(`${name}.res`),
            '--policy-snapshot', path('snap.json'), '--policy-pubkey', bytesToHex(policyKeys.publicKey), ...extra,
          ])
        ),
        { show: () => {}, now: at, ...io }
      );
    return { path, request, sign };
  }

  it('counts what it signs, shows the window, and stops at the cap', async () => {
    const { path, request, sign } = await setup();
    for (const name of ['a', 'b', 'c']) await request(name);
    const ledger = ['--ledger', path('spends.jsonl'), '--spent-log', path('spent.jsonl'), '--yes'];
    const shown: string[] = [];
    await sign('a', ledger, { show: (t) => shown.push(t) });
    await sign('b', ledger, { show: (t) => shown.push(t) });
    expect(shown[0]).toContain('0 of 600 already used in 3600s');
    expect(shown[1]).toContain('250 of 600 already used in 3600s');
    await expectCode(sign('c', ledger), 'mismatch', /window total 750 exceeds max 600/);
    expect(existsSync(path('c.res'))).toBe(false);
    expect(await readSpendLog(path('spends.jsonl'))).toHaveLength(2);
    expect(readFileSync(path('spent.jsonl'), 'utf8').trim().split('\n')).toHaveLength(2);
    // An hour later the first two have left the window, and the request still works.
    await sign('c', ledger, { now: new Date('2026-12-31T09:00:00.000Z') });
    expect(existsSync(path('c.res'))).toBe(true);
  });

  it('checks the window again after the prompt, when another signer was faster', async () => {
    const { path, request, sign } = await setup();
    for (const name of ['a', 'b', 'c']) await request(name);
    const ledger = ['--ledger', path('spends.jsonl'), '--spent-log', path('spent.jsonl')];
    await sign('a', [...ledger, '--yes']);
    const slow = sign('b', ledger, {
      confirm: async () => {
        await sign('c', [...ledger, '--yes']);
        return 'y';
      },
    });
    await expectCode(slow, 'mismatch', /window total 750 exceeds max 600/);
    expect(existsSync(path('b.res'))).toBe(false);
    expect(await readSpendLog(path('spends.jsonl'))).toHaveLength(2);
    // The refused request was not signed, so its id is still free.
    expect(readFileSync(path('spent.jsonl'), 'utf8').trim().split('\n')).toHaveLength(2);
  });

  it('refuses a windowed policy without a ledger, and says which flag to add', async () => {
    const { request, sign } = await setup();
    await request('a');
    const err = await sign('a', ['--yes']).catch((e: unknown) => e);
    expect((err as Error).message).toMatch(/no spend history/);
    expect(renderCliError(err, { json: false })).toContain('--ledger spends.jsonl');
  });

  it('refuses a ledger it could not use', async () => {
    const { path, sign } = await setup();
    expect(() =>
      parseAirgapSignArgs(
        parseArgs(['airgap-sign', '--request', 'r', '--key-file', 'k', '--out', 'o', '--ledger', 'spends.jsonl'])
      )
    ).toThrow(/--ledger needs --policy-snapshot/);
    const same = ['--ledger', 'log.jsonl', '--spent-log', './log.jsonl'];
    expect(() =>
      parseAirgapSignArgs(
        parseArgs([
          'airgap-sign', '--request', 'r', '--key-file', 'k', '--out', 'o', '--policy-snapshot', 's', '--policy-pubkey', 'p', ...same,
        ])
      )
    ).toThrow(/must be two files/);
    await runAirgapRequest(
      parseAirgapRequestArgs(
        parseArgs(['airgap-request', '--pubkey', pub, '--digest', 'ab'.repeat(32), '--out', path('raw.req')])
      )
    );
    await expectCode(
      sign('raw', ['--ledger', path('spends.jsonl'), '--yes']),
      'invalid-type',
      /digest request has no amount/
    );
  });

  it('records nothing when the output file is already there', async () => {
    const { path, request, sign } = await setup();
    await request('a');
    writeFileSync(path('a.res'), 'keep me');
    const logs = ['--ledger', path('spends.jsonl'), '--spent-log', path('spent.jsonl'), '--yes'];
    await expectCode(sign('a', logs), 'duplicate', /already exists/);
    expect(readFileSync(path('a.res'), 'utf8')).toBe('keep me');
    expect(existsSync(path('spends.jsonl'))).toBe(false);
    expect(existsSync(path('spent.jsonl'))).toBe(false);
  });

  it('refuses a request that expired while the prompt was open', async () => {
    const { path, request, sign } = await setup();
    const soon = new Date(Date.now() + 1500).toISOString();
    await request('a', '--expires', soon);
    const logs = ['--ledger', path('spends.jsonl')];
    const late = sign('a', logs, {
      now: undefined,
      confirm: () => new Promise((resolve) => setTimeout(() => resolve('y'), 1600)),
    });
    await expectCode(late, 'expired', /has passed/);
    expect(existsSync(path('spends.jsonl'))).toBe(false);
  });
});
