/**
 * Spec v1.2.12 additions: external-file support (§External File Support) and
 * the validation-status taxonomy (§Validation Status).
 */
import { describe, expect, it } from 'vitest';

import { checkExternalFiles, digestExtFile, type ExtFileReader,formatExternalFiles, seal } from '../seal.js';
import { generateSealKeyPair } from '../sign/keygen.js';
import { importPrivateKey } from '../sign/keyutil.js';
import { sealSign } from '../sign/signer.js';
import { enc } from './bytes.js';
import { findAllSEALRecords } from './parse.js';

const text = (s: string) => enc.encode(s);

/** Reader from a plain map; absent names are Missing. */
function mapReader(files: Record<string, Uint8Array | 'inaccessible'>): ExtFileReader {
  return async (name) => {
    const v = files[name];
    if (v === undefined) {return { status: 'missing' };}
    if (v === 'inaccessible') {return { status: 'inaccessible' };}
    return { data: v };
  };
}

async function signText(extraFields?: Record<string, string>) {
  const kp = await generateSealKeyPair('rsa');
  const key = await importPrivateKey(kp.pkcs8B64, 'rsa');
  const signed = await sealSign(text('hello seal world\n'), {
    domain: 'photos.example',
    key,
    alg: 'rsa',
    extraFields,
  });
  return { kp, signed };
}

describe('parse: ext= field-name grammar (spec §ext)', () => {
  it('parses dotted field names and empty labels', () => {
    const buf = text('<seal seal="1" exta="sha256:base64" ext.science="science.dat" extd.science="abcd" ext.="x.bin" ext...data="y.bin" />');
    const [rec] = findAllSEALRecords(buf);
    expect(rec).toBeDefined();
    expect(rec!.fields.exta).toBe('sha256:base64');
    expect(rec!.fields['ext.science']).toBe('science.dat');
    expect(rec!.fields['extd.science']).toBe('abcd');
    expect(rec!.fields['ext.']).toBe('x.bin');
    expect(rec!.fields['ext...data']).toBe('y.bin');
    expect(rec!.duplicateFields).toEqual([]);
  });

  it('tracks duplicate field names (last wins, spec: duplicate labels are an error)', () => {
    const buf = text('<seal seal="1" ext.a="one.dat" ext.a="two.dat" />');
    const [rec] = findAllSEALRecords(buf);
    expect(rec!.fields['ext.a']).toBe('two.dat');
    expect(rec!.duplicateFields).toEqual(['ext.a']);
  });
});

describe('digestExtFile', () => {
  it('computes base64 and hex digests per exta', async () => {
    const data = text('external payload');
    const b64 = await digestExtFile(data, 'sha256:base64');
    const hex = await digestExtFile(data, 'sha256:hex');
    expect(b64.digest).toBe('2jsxQktbBPVIzcs5yz1fWoox7dnxLRvfu4y0ukmFGRQ=');
    expect(hex.digest).toBe('da3b31424b5b04f548cdcb39cb3d5f5a8a31edd9f12d1bdfbb8cb4ba49851914');
    expect(b64.error).toBeUndefined();
  });

  it('rejects unsupported algorithms and encodings', async () => {
    expect((await digestExtFile(text('x'), 'md5:base64')).error).toBeDefined();
    expect((await digestExtFile(text('x'), 'sha1:base64')).error).toBeDefined();
    expect((await digestExtFile(text('x'), 'sha224:base64')).error).toBeDefined();
    expect((await digestExtFile(text('x'), 'sha256:base32')).error).toBeDefined();
  });
});

describe('checkExternalFiles: the seven spec states', () => {
  const payload = text('external file bytes');
  const goodDigest = async () => (await digestExtFile(payload, 'sha256:base64')).digest!;

  it('Matched', async () => {
    const res = await checkExternalFiles(
      { exta: 'sha256:base64', 'ext.f': 'f.bin', 'extd.f': await goodDigest() },
      mapReader({ 'f.bin': payload }),
    );
    expect(res).toEqual([{ label: 'f', filename: 'f.bin', state: 'Matched', detail: undefined }]);
  });

  it('Mismatched', async () => {
    const res = await checkExternalFiles(
      { exta: 'sha256:base64', 'ext.f': 'f.bin', 'extd.f': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' },
      mapReader({ 'f.bin': payload }),
    );
    expect(res[0]!.state).toBe('Mismatched');
  });

  it('Missing', async () => {
    const res = await checkExternalFiles(
      { exta: 'sha256:base64', 'ext.f': 'gone.bin', 'extd.f': await goodDigest() },
      mapReader({}),
    );
    expect(res[0]!.state).toBe('Missing');
  });

  it('Inaccessible', async () => {
    const res = await checkExternalFiles(
      { exta: 'sha256:base64', 'ext.f': 'etc.bin', 'extd.f': await goodDigest() },
      mapReader({ 'etc.bin': 'inaccessible' }),
    );
    expect(res[0]!.state).toBe('Inaccessible');
  });

  it('Present when the file exists and there is no extd digest', async () => {
    const res = await checkExternalFiles({ exta: 'sha256:base64', 'ext.f': 'f.bin' }, mapReader({ 'f.bin': payload }));
    expect(res[0]!.state).toBe('Present');
    expect(res[0]!.detail).toBe('no extd digest to validate');
  });

  it('Missing for a no-digest entry whose file does not exist (reader provided)', async () => {
    const res = await checkExternalFiles({ exta: 'sha256:base64', 'ext.f': 'gone.bin' }, mapReader({}));
    expect(res[0]!.state).toBe('Missing');
  });

  it('Present is unchecked when no reader is provided', async () => {
    const res = await checkExternalFiles({ exta: 'sha256:base64', 'ext.f': 'f.bin' });
    expect(res[0]!.state).toBe('Present');
    expect(res[0]!.detail).toContain('no file reader provided');
  });

  it('Unknown (digest without filename)', async () => {
    const res = await checkExternalFiles({ exta: 'sha256:base64', 'extd.f': await goodDigest() }, mapReader({}));
    expect(res[0]!.state).toBe('Unknown');
    expect(res[0]!.filename).toBeNull();
  });

  it('Error: absolute path, upward traversal, backslash, empty name', async () => {
    const fields = {
      exta: 'sha256:base64',
      'ext.abs': '/etc/shadow',
      'ext.up': 'dir/../evil.bin',
      'ext.bsl': 'dir\\file.bin',
      'ext.empty': '',
    };
    const res = await checkExternalFiles(fields, mapReader({}));
    expect(res.map((r) => [r.label, r.state, r.detail])).toEqual([
      ['abs', 'Error', 'absolute path'],
      ['up', 'Error', 'upward traversal'],
      ['bsl', 'Error', 'backslash path notation'],
      ['empty', 'Error', 'empty filename'],
    ]);
  });

  it('digest may precede filename (attribute order is not semantic)', async () => {
    const res = await checkExternalFiles(
      { exta: 'sha256:base64', 'extd.f': await goodDigest(), 'ext.f': 'f.bin' },
      mapReader({ 'f.bin': payload }),
    );
    expect(res[0]!.state).toBe('Matched');
  });

  it('Error: duplicate labels', async () => {
    const res = await checkExternalFiles(
      { 'ext.a': 'two.dat', 'extd.a': 'xx' },
      mapReader({}),
      ['ext.a'],
    );
    expect(res[0]!.state).toBe('Error');
    expect(res[0]!.detail).toBe('duplicate label');
  });

  it('Inaccessible when no reader is provided', async () => {
    const res = await checkExternalFiles(
      { exta: 'sha256:base64', 'ext.f': 'f.bin', 'extd.f': await goodDigest() },
    );
    expect(res[0]!.state).toBe('Inaccessible');
    expect(res[0]!.detail).toBe('no file reader provided');
  });

  it('Unknown when exta is missing or unsupported', async () => {
    const noExtA = await checkExternalFiles({ 'ext.f': 'f.bin', 'extd.f': 'abcd' }, mapReader({ 'f.bin': payload }));
    expect(noExtA[0]!.state).toBe('Unknown');
    const badExtA = await checkExternalFiles({ exta: 'sha256:base32', 'ext.f': 'f.bin', 'extd.f': 'abcd' }, mapReader({ 'f.bin': payload }));
    expect(badExtA[0]!.state).toBe('Unknown');
  });
});

describe('formatExternalFiles', () => {
  it('renders the spec-shaped listing and the invalid-signature warning', async () => {
    const out = formatExternalFiles(
      [
        { label: 'a', filename: 'dir/a.dat', state: 'Matched' },
        { label: 'b', filename: 'dir/b.dat', state: 'Missing' },
      ],
      false,
    );
    expect(out).toContain('Warning: SEAL signature is invalid. External files are unverifiable.');
    expect(out).toContain('The SEAL signature\'s external files:');
    expect(out).toContain('  - Matched: dir/a.dat');
    expect(out).toContain('  - Missing: dir/b.dat');
  });

  it('sanitizes control characters in filenames', () => {
    const out = formatExternalFiles([{ label: 'e', filename: 'evil\u001b[31m.dat', state: 'Present' }], true);
    expect(out).not.toContain('\u001b');
    expect(out).toContain('evil?[31m.dat');
  });
});

describe('validation-status taxonomy (spec §Validation Status)', () => {
  it('Valid', async () => {
    const { kp, signed } = await signText();
    const [res] = await seal.validateBuffer(signed.embedded, 'a.txt', {
      dnsOverride: `seal=1 ka=rsa p=${kp.spkiB64}`,
    });
    expect(res.status).toBe('Valid');
  });

  it('Invalid/Tampered', async () => {
    const { kp, signed } = await signText();
    const tampered = signed.embedded.slice();
    tampered[2] ^= 0x01; // flip a body byte; record intact
    const [res] = await seal.validateBuffer(tampered, 'a.txt', {
      dnsOverride: `seal=1 ka=rsa p=${kp.spkiB64}`,
    });
    expect(res.status).toBe('Invalid/Tampered');
  });

  it('Invalid/Revoked', async () => {
    const { signed } = await signText();
    const [res] = await seal.validateBuffer(signed.embedded, 'a.txt', {
      dnsOverride: `seal=1 ka=rsa p=revoke`,
    });
    expect(res.status).toBe('Invalid/Revoked');
  });

  it('Unverifiable (no matching DNS record)', async () => {
    const { signed } = await signText();
    const [res] = await seal.validateBuffer(signed.embedded, 'a.txt', {
      dnsOverride: 'seal=9 ka=rsa p=aGVsbG8=',
    });
    expect(res.status).toBe('Unverifiable');
  });

  it('Unverifiable (no SEAL record at all)', async () => {
    const [res] = await seal.validateBuffer(text('no signature here\n'), 'a.txt');
    expect(res.status).toBe('Unverifiable');
  });

  it('Invalid/Malformed (undecodable signature)', async () => {
    const bad = text('<seal seal="1" ka="rsa" da="sha256" sf="date:base64" b="F~S,s~f" d="x.example" s="20240601120000:@@BAD@@" />');
    const [res] = await seal.validateBuffer(bad, 'a.txt', { dnsOverride: 'seal=1 ka=rsa p=aGVsbG8=' });
    expect(res.status).toBe('Invalid/Malformed');
  });

  it('Valid/Suspect (r= date revokes the key after signing)', async () => {
    const { kp, signed } = await signText();
    const [res] = await seal.validateBuffer(signed.embedded, 'a.txt', {
      dnsOverride: `seal=1 ka=rsa p=${kp.spkiB64} r=20300101000000`,
    });
    expect(res.valid).toBe(true);
    expect(res.status).toBe('Valid/Suspect');
  });

  it('Unattributable (inline pk= valid crypto, key not bound to domain)', async () => {
    const kp = await generateSealKeyPair('rsa');
    const key = await importPrivateKey(kp.pkcs8B64, 'rsa');
    const signed = await sealSign(text('inline key file\n'), {
      domain: 'photos.example',
      key,
      alg: 'rsa',
      extraFields: { pk: kp.spkiB64 },
    });
    const [res] = await seal.validateBuffer(signed.embedded, 'a.txt', {
      dnsOverride: 'seal=1 ka=rsa p=aGVsbG8=',
    });
    expect(res.valid).toBe(true);
    expect(res.auth).toBe(false);
    expect(res.status).toBe('Unattributable');
  });

  it('b= with a negative anchor is an invalid range (would hash zero padding)', async () => {
    for (const spec of ['-50~S,s~f', 'F-30~S,s~f', 'F~S,-50~f']) {
      const body = text(`body<seal seal="1" ka="rsa" da="sha256" sf="date:base64" b="${spec}" d="x.example" s="20240601120000:QUFBQQ" />`);
      const [r] = await seal.validateBuffer(body, 'a.txt', { dnsOverride: 'seal=1 ka=rsa p=aGVsbG8=' });
      expect(r.status).toBe('Invalid/Malformed');
      expect(r.error).toContain('outside file');
    }
  });

  it('Invalid/Unauthenticated (exclusion covers the SEAL record itself)', async () => {
    const prefix = 'x'.repeat(200);
    const rec = '<seal seal="1" ka="rsa" da="sha256" sf="date:base64" b="F~100" d="x.example" s="20240601120000:QUFBQQ" />';
    const [res] = await seal.validateBuffer(text(prefix + rec), 'a.txt', { dnsOverride: 'seal=1 ka=rsa p=aGVsbG8=' });
    expect(res.status).toBe('Invalid/Unauthenticated');
    expect(res.error).toBe('exclusion range covers part of the SEAL record');
  });

  it('Valid/Unauthenticated is spec-defined but not auto-detected (needs per-format minimum exclusions)', async () => {
    // Mid-file exclusion that does not touch the record: stays Valid — the
    // spec's Valid/Unauthenticated needs FORMATS.md minimum-exclusion data.
    const body = text('x'.repeat(100) + 'y'.repeat(50) + '<seal seal="1" ka="rsa" da="sha256" sf="date:base64" b="F~100,150~S,s~f" d="x.example" s="20240601120000:QUFBQQ" />');
    const [res] = await seal.validateBuffer(body, 'a.txt', {
      dnsOverride: 'seal=1 ka=rsa p=aGVsbG8=',
      verifyOverride: true,
    });
    expect(res.valid).toBe(true);
    expect(res.status).toBe('Valid');
    expect(res.warnings.filter((w) => w.includes('exclusion'))).toEqual([]);
  });
});

describe('external files end to end (sign → validate with reader)', () => {
  it('signed ext fields validate Matched through validateBuffer', async () => {
    const payload = text('companion data');
    const exta = 'sha256:base64';
    const digest = (await digestExtFile(payload, exta)).digest!;
    const { kp, signed } = await signText({ exta, 'ext.data': 'companion.dat', 'extd.data': digest });
    const [res] = await seal.validateBuffer(signed.embedded, 'manifest.txt', {
      dnsOverride: `seal=1 ka=rsa p=${kp.spkiB64}`,
      externalFileReader: mapReader({ 'companion.dat': payload }),
    });
    expect(res.status).toBe('Valid');
    expect(res.externalFiles).toEqual([{ label: 'data', filename: 'companion.dat', state: 'Matched', detail: undefined }]);
  });

  it('invalid signature flags external files unverifiable', async () => {
    const { signed } = await signText({ exta: 'sha256:base64', 'ext.data': 'companion.dat', 'extd.data': 'abcd' });
    const [res] = await seal.validateBuffer(signed.embedded, 'manifest.txt', {
      dnsOverride: 'seal=9 ka=rsa',
      externalFileReader: mapReader({}),
    });
    expect(res.externalFiles).toHaveLength(1);
    expect(res.warnings.some((w) => w.includes('External files are unverifiable'))).toBe(true);
  });
});
