/**
 * External-file support (spec v1.2.12 §External File Support).
 *
 * A SEAL record may reference companion files via:
 *   - `exta=<digestAlg>:<encoding>` — digest algorithm and encoding shared by
 *     all external files of the record (e.g. `sha256:base64`).
 *   - `ext.<label>=<filename>` — relative path of one external file.
 *   - `extd.<label>=<digest>` — expected digest (encoded per `exta`).
 *
 * Filesystem access is injected: the package stays platform-neutral, the
 * caller maps filenames to bytes (Node fs, browser fetch, test stub).
 */
import { b64decode, hexdecode } from './bytes.js';
import type { SealRecordFields } from './parse.js';
import { mapDigestAlg } from './sig.js';

/** Per-file validation state (spec §External File Support, state list). */
export type ExtFileState = 'Error' | 'Missing' | 'Inaccessible' | 'Present' | 'Matched' | 'Mismatched' | 'Unknown';

/** Outcome for one external-file entry. */
export interface ExtFileResult {
  label: string;
  /** Filename from `ext.label`, or null for a digest-only entry. */
  filename: string | null;
  state: ExtFileState;
  /** Why, in one short clause (safe to display). */
  detail?: string;
}

/**
 * What the reader found for one filename. `missing` = the validator can see
 * the filesystem and the file is not there; `inaccessible` = exists but
 * cannot be read (permission, non-regular file, dangling link, …).
 */
export type ExtFileRead = { data: Uint8Array } | { status: 'missing' } | { status: 'inaccessible' };

/** Resolve one external filename to its bytes or an access failure. */
export type ExtFileReader = (filename: string) => Promise<ExtFileRead> | ExtFileRead;

/** Parsed `exta` value: digest algorithm plus digest encoding. */
interface ExtaSpec {
  hashAlg: string;
  encoding: 'base64' | 'hex';
  error: string | null;
}

function parseExta(exta: string | undefined): ExtaSpec | null {
  if (!exta) {return null;}
  const [algName, encoding = 'base64'] = exta.split(':');
  const hashAlg = mapDigestAlg(algName);
  if (!hashAlg || hashAlg === 'SHA-1') {return { hashAlg: '', encoding: 'base64', error: `unsupported exta algorithm: ${algName} (spec supports sha256/sha384/sha512)` };}
  if (hashAlg === 'SHA-224') {return { hashAlg: '', encoding: 'base64', error: 'WebCrypto has no SHA-224' };}
  if (encoding !== 'base64' && encoding !== 'hex') {return { hashAlg: '', encoding: 'base64', error: `unsupported exta encoding: ${encoding}` };}
  return { hashAlg, encoding, error: null };
}

/** Compute the `extd` value for file bytes (`exta` = `<alg>:<encoding>`). */
export async function digestExtFile(data: Uint8Array, exta: string): Promise<{ digest?: string; error?: string }> {
  const spec = parseExta(exta);
  if (!spec) {return { error: 'missing exta' };}
  if (spec.error) {return { error: spec.error };}
  const d = new Uint8Array(await crypto.subtle.digest(spec.hashAlg, data));
  if (spec.encoding === 'hex') {
    return { digest: Array.from(d).map((b) => b.toString(16).padStart(2, '0')).join('') };
  }
  return { digest: btoa(String.fromCharCode(...d)) };
}

/** Path check per spec: relative, no upward traversal, no backslash, non-empty. */
function pathError(filename: string): string | null {
  if (!filename) {return 'empty filename';}
  if (filename.startsWith('/') || /^[A-Za-z]:/.test(filename)) {return 'absolute path';}
  if (filename.includes('\\')) {return 'backslash path notation';}
  // Windows normalizes trailing dots/spaces away, so '.. ' traverses there.
  if (filename.split('/').some((seg) => seg.trim() === '..')) {return 'upward traversal';}
  return null;
}

/** Strip control characters (ANSI escapes etc.) before display. */
function sanitize(s: string): string {
  // eslint-disable-next-line no-control-regex -- stripping control chars is the purpose
  return s.replaceAll(/[\x00-\x1f\x7f]/g, '?');
}

interface ExtEntry {
  label: string;
  filename?: string;
  digest?: string;
  duplicated: boolean;
}

function collectEntries(fields: SealRecordFields, duplicateFields: string[] | undefined): { entries: ExtEntry[]; exta: ExtaSpec | null } {
  const exta = parseExta(fields.exta);
  const map = new Map<string, ExtEntry>();
  for (const key of Object.keys(fields)) {
    if (key.startsWith('ext.')) {
      const label = key.slice(4);
      if (!/^[A-Za-z0-9._+-]*$/.test(label)) {continue;}
      // Merge — attribute order is not semantic: extd.<label> may come first.
      const e = map.get(label) || { label, duplicated: false };
      e.filename = fields[key];
      map.set(label, e);
    } else if (key.startsWith('extd.')) {
      const label = key.slice(5);
      if (!/^[A-Za-z0-9._+-]*$/.test(label)) {continue;}
      const e = map.get(label) || { label, duplicated: false };
      e.digest = fields[key];
      map.set(label, e);
    }
  }
  if (duplicateFields) {
    for (const name of duplicateFields) {
      const label = name.startsWith('ext.') ? name.slice(4) : name.startsWith('extd.') ? name.slice(5) : null;
      if (label === null || !/^[A-Za-z0-9._+-]*$/.test(label)) {continue;}
      const e = map.get(label);
      if (e) {e.duplicated = true;}
    }
  }
  return { entries: [...map.values()], exta };
}

/** Decode an `extd` value per the exta encoding and compare with the computed digest. */
function digestMatches(want: string, got: Uint8Array, encoding: 'base64' | 'hex'): boolean {
  let expected: Uint8Array | null;
  if (encoding === 'hex') {expected = hexdecode(want);}
  else {
    try {expected = b64decode(want);}
    catch {expected = null;}
  }
  if (!expected || expected.length !== got.length) {return false;}
  return expected.every((b, i) => b === got[i]);
}

/**
 * Validate the external files referenced by a SEAL record.
 *
 * `readFile` supplies file contents (pass a Node fs-backed or fetch-backed
 * implementation; without one, digest-checked entries report `Inaccessible`
 * with a detail saying no reader was provided). Duplicate labels are
 * reported as `Error` per spec. Never throws — failures become per-file states.
 */
export async function checkExternalFiles(
  fields: SealRecordFields,
  readFile?: ExtFileReader,
  duplicateFields?: string[],
): Promise<ExtFileResult[]> {
  const { entries, exta } = collectEntries(fields, duplicateFields);
  if (entries.length === 0) {return [];}

  const results: ExtFileResult[] = [];
  for (const e of entries) {
    if (e.duplicated) {
      results.push({ label: e.label, filename: e.filename ?? null, state: 'Error', detail: 'duplicate label' });
      continue;
    }

    // Digest-only entry: spec state Unknown (nothing to check without a filename).
    if (e.filename === undefined) {
      results.push({ label: e.label, filename: null, state: 'Unknown', detail: 'digest without filename' });
      continue;
    }
    const pathErr = pathError(e.filename);
    if (pathErr) {
      results.push({ label: e.label, filename: e.filename, state: 'Error', detail: pathErr });
      continue;
    }
    // Filename present without a digest: check existence (spec: Present
    // requires the file to exist), then report not-validated.
    if (e.digest === undefined) {
      if (!readFile) {
        results.push({ label: e.label, filename: e.filename, state: 'Present', detail: 'existence unchecked — no file reader provided' });
        continue;
      }
      let read: ExtFileRead;
      try {
        read = await readFile(e.filename);
      } catch {
        read = { status: 'inaccessible' };
      }
      results.push({
        label: e.label,
        filename: e.filename,
        state: 'data' in read ? 'Present' : read.status === 'missing' ? 'Missing' : 'Inaccessible',
        detail: 'data' in read ? 'no extd digest to validate' : undefined,
      });
      continue;
    }
    // File + digest: read and compare.
    if (!readFile) {
      results.push({ label: e.label, filename: e.filename, state: 'Inaccessible', detail: 'no file reader provided' });
      continue;
    }
    if (!exta || exta.error) {
      results.push({ label: e.label, filename: e.filename, state: 'Unknown', detail: exta?.error || 'no exta to decode digest' });
      continue;
    }
    let read: ExtFileRead;
    try {
      read = await readFile(e.filename);
    } catch (err) {
      results.push({ label: e.label, filename: e.filename, state: 'Inaccessible', detail: `reader threw: ${err instanceof Error ? err.message : 'error'}` });
      continue;
    }
    if (!('data' in read)) {
      results.push({ label: e.label, filename: e.filename, state: read.status === 'missing' ? 'Missing' : 'Inaccessible' });
      continue;
    }
    const got = new Uint8Array(await crypto.subtle.digest(exta.hashAlg, read.data));
    const matched = digestMatches(e.digest, got, exta.encoding);
    results.push({
      label: e.label,
      filename: e.filename,
      state: matched ? 'Matched' : 'Mismatched',
      detail: matched ? undefined : 'digest mismatch',
    });
  }
  return results;
}

/** Render the spec-shaped user listing; warns when the signature is invalid. */
export function formatExternalFiles(results: ExtFileResult[], signatureValid: boolean): string {
  const lines: string[] = [];
  if (!signatureValid && results.length > 0) {lines.push('Warning: SEAL signature is invalid. External files are unverifiable.');}
  if (results.length === 0) {return lines.join('\n');}
  lines.push("The SEAL signature's external files:");
  for (const r of results) {
    const name = r.filename ?? '<digest only>';
    lines.push(`  - ${r.state}${r.detail ? ` (${sanitize(r.detail)})` : ''}: ${sanitize(name)}`);
  }
  return lines.join('\n');
}
