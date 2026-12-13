/**
 * SEAL validation orchestration
 * (mirrors the C `SealVerify` / `_SealValidateRevoke` / `SealInlineAuthenticate`
 * `SealDoubleDigest` and the upstream top-level `validateBuffer`).
 */
import { b64decode, enc, u8 } from './bytes.js';
import { dnsLookup, parseDNSTXT } from './dns.js';
import { checkExternalFiles,type ExtFileReader, type ExtFileResult } from './ext.js';
import { type SealRecordFields } from './parse.js';
import { computeByteRanges } from './ranges.js';
import { scanByFormat,type SealScanRecord } from './scan.js';
import { decodeSig, mapDigestAlg, verifySignature } from './sig.js';

/** Options for {@link validateBuffer}. */
export interface SealValidateOptions {
  /** Raw DNS TXT string, pre-parsed fields object, or array of either. */
  dnsOverride?: string | SealDnsOverride | Array<string | SealDnsOverride>;
  /** Per-domain DNS overrides. Values follow dnsOverride rules. */
  dnsOverrideMap?: Record<string, string | SealDnsOverride | Array<string | SealDnsOverride>>;
  /**
   * File reader for `ext=` external-file entries (spec §External File
   * Support). Node fs / browser fetch / test stub. When omitted,
   * `result.externalFiles` is not computed at all (only a direct
   * `checkExternalFiles()` call without a reader reports entries
   * `Inaccessible`).
   */
  externalFileReader?: ExtFileReader;
  /**
   * Upstream test seam (SEAL-JS parity): marks every record `valid: true` and
   * `auth: true` WITHOUT any signature verification. Never enable outside
   * tests.
   * @internal
   */
  verifyOverride?: boolean;
}

/** A DNS fields object (or raw TXT string) standing in for real DNS. */
export interface SealDnsOverride {
  [field: string]: string | Uint8Array | undefined;
}

/** Result of validating one SEAL record. */
export interface SealValidationResult {
  /** Crypto validated against the DNS public key. */
  valid: boolean;
  /** Signature authenticated (inline pk= path may authenticate without crypto). */
  auth: boolean;
  revoked: boolean;
  /** Spec §Validation Status outcome (v1.2.12 taxonomy). */
  status: SealStatus;
  domain: string;
  keyAlg: string;
  sigFormat: string;
  timestamp: string | null;
  /** Filename passed to validateBuffer (informational). */
  filename?: string;
  /** 1-based index of this record within the file. */
  recordIndex?: number;
  /** Total records found in the file. */
  recordCount?: number;
  error: string | null;
  warnings: string[];
  fields: SealRecordFields;
  /** External-file check results (spec §External File Support); set when the record references ext files and a reader was provided. */
  externalFiles?: ExtFileResult[];
  /** DNS record that matched (when valid or revoked). */
  matchedDNS?: DnsParsedFields | null;
  /** Computed double digest, hex (debug). */
  debugDigest?: string;
  /** Human-readable b= range description (debug). */
  byteDesc?: string;
}

/**
 * Validation outcome taxonomy (spec v1.2.12 §Validation Status).
 * `Valid/Unauthenticated` (exclusion beyond the format's minimum) is defined
 * by the spec but not auto-detected: minimum exclusions are per-format
 * (FORMATS.md) data the verifier does not model. `Invalid/Unauthenticated`
 * fires when an exclusion covers part of the SEAL record itself.
 */
export type SealStatus =
  | 'Valid'
  | 'Valid/Suspect'
  | 'Valid/Unauthenticated'
  | 'Invalid/Malformed'
  | 'Invalid/Tampered'
  | 'Invalid/Revoked'
  | 'Invalid/Unauthenticated'
  | 'Unverifiable'
  | 'Unattributable';

export type SealValidatorResult = SealValidationResult[];

/** Parsed DNS TXT fields: string values plus decoded binary key slots. */
export type DnsParsedFields = SealRecordFields & {
  _pBin?: Uint8Array | null;
  _pkdBin?: Uint8Array | null;
};

type DnsFields = DnsParsedFields;

/** Concatenate the selected ranges and hash them (mirrors EVP_Digest*). */
async function hashRanges(
  bytes: Uint8Array,
  ranges: Array<[number, number]>,
  hashAlg: string,
): Promise<{ rawBytes: Uint8Array; digest: Uint8Array }> {
  let totalLen = 0;
  for (const [s, e] of ranges) {totalLen += e - s;}

  const rawBytes = new Uint8Array(totalLen);
  let off = 0;
  for (const [s, e] of ranges) {
    rawBytes.set(bytes.subarray(s, e), off);
    off += e - s;
  }
  const digest = new Uint8Array(await crypto.subtle.digest(hashAlg, rawBytes));
  return { rawBytes, digest };
}

/**
 * Compute the double-digest if id= or a timestamp is present.
 * (Mirrors SealDoubleDigest.) Pre-image: `date ":" [id ":"] primaryDigest`.
 * Returns verifyInput = raw pre-image bytes (WebCrypto hashes internally)
 * and digest = the final computed digest (debug/display).
 */
async function doubleDigest(
  primaryRawBytes: Uint8Array,
  primaryDigest: Uint8Array,
  hashAlg: string,
  sigdate: string | null,
  userid: string | null,
): Promise<{ verifyInput: Uint8Array; digest: Uint8Array }> {
  if (!sigdate && !userid) {
    // No double-digest: verify() will hash primaryRawBytes itself.
    return { verifyInput: primaryRawBytes, digest: primaryDigest };
  }

  // Build pre-image: sigdate ":" userid ":" primaryDigest-bytes
  const parts: Uint8Array[] = [];
  if (sigdate) {
    parts.push(enc.encode(sigdate));
    parts.push(enc.encode(':'));
  }
  if (userid) {
    parts.push(enc.encode(userid));
    parts.push(enc.encode(':'));
  }
  parts.push(primaryDigest); // first digest as raw bytes

  let len = 0;
  for (const p of parts) {len += p.length;}
  const preImage = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    preImage.set(p, o);
    o += p.length;
  }

  const d2 = new Uint8Array(await crypto.subtle.digest(hashAlg, preImage));
  return { verifyInput: preImage, digest: d2 };
}

/**
 * DNS record matching (mirrors the loop inside SealVerify()):
 * seal=, ka=, uid=, kv= must agree before trusting the public key.
 */
function dnsRecordMatches(recFields: SealRecordFields, dnsFields: SealRecordFields): boolean {
  // seal version must match
  const recSeal = recFields.seal || '';
  const dnsSeal = dnsFields.seal || '';
  if (!recSeal || !dnsSeal || recSeal !== dnsSeal) {return false;}

  // If DNS specifies ka, record must agree
  if (dnsFields.ka && dnsFields.ka !== recFields.ka) {return false;}

  // If DNS specifies uid, record must agree
  if (dnsFields.uid && dnsFields.uid !== recFields.uid) {return false;}

  // kv must match (both default to "1")
  const recKv = recFields.kv || '1';
  const dnsKv = dnsFields.kv || '1';
  if (recKv !== dnsKv) {return false;}

  return true;
}

/** Spec §DNS Revocation: r= is ISO 8601 ("2024-04-03T12:34:56"); the C reference
 * compares digit-normalized strings. Signature timestamps are digit strings. */
function normalizeDate(s: string): string {
  return s.replaceAll(/\D/g, '');
}

/** Revocation check (mirrors _SealValidateRevoke). */
function isRevoked(sigdate: string | null, dnsFields: SealRecordFields): boolean {
  if (dnsFields.p === 'revoke') {return true;}
  const r = dnsFields.r;
  if (r === undefined || r === null) {return false;}
  if (r === '' || r === 'revoke') {return true;} // global revoke
  if (!sigdate) {return true;}
  // r= is a date string; if sigdate >= r, it's revoked. Normalized per spec
  // §DNS Revocation (ISO 8601); a value with no digits is an invalid date →
  // explicitly invalid due to revocation (§Metadata Signature to DNS Matching).
  const rn = normalizeDate(r);
  if (!rn) {return true;}
  const sn = normalizeDate(sigdate);
  const minLen = Math.min(sn.length, rn.length);
  return sn.substring(0, minLen) >= rn.substring(0, minLen);
}

/** Spec §Validation Status `Valid/Suspect`: r= is a date that revokes the key AFTER signing. */
function suspectDateRevoke(sigdate: string | null, dnsFields: SealRecordFields): boolean {
  const r = dnsFields.r;
  if (!sigdate || !r || r === '' || r === 'revoke') {return false;}
  const rn = normalizeDate(r);
  if (!rn) {return false;}
  const sn = normalizeDate(sigdate);
  const minLen = Math.min(sn.length, rn.length);
  return sn.substring(0, minLen) < rn.substring(0, minLen);
}

/** Complement of the covered ranges within [0, fileLen), sorted. */
function computeGaps(ranges: Array<[number, number]>, fileLen: number): Array<[number, number]> {
  const gaps: Array<[number, number]> = [];
  let cursor = 0;
  for (const [s, e] of [...ranges].sort((a, b) => a[0] - b[0])) {
    if (s > cursor) {gaps.push([cursor, s]);}
    if (e > cursor) {cursor = e;}
  }
  if (cursor < fileLen) {gaps.push([cursor, fileLen]);}
  return gaps;
}

/**
 * Inline public-key authentication (mirrors SealInlineAuthenticate).
 * When a SEAL record has pk=, validate the signature using pk=, then check
 * against DNS for either p= (exact key match) or pkd=/pka= (key digest).
 */
async function inlineAuthenticate(pkBin: Uint8Array, dnsFields: SealRecordFields): Promise<{ authenticated: boolean; error: string | null }> {
  // Key-digest authentication (vendor Case B). Vendor Case A (exact p= match)
  // is handled at the call site; the vendor's !pk guard never fires there.
  const pkd = dnsFields.pkd;
  const pka = dnsFields.pka;

  if (!pkd || !pka) {return { authenticated: false, error: 'cannot authenticate inline key' };}

  const hashAlg = mapDigestAlg(pka);
  if (!hashAlg) {return { authenticated: false, error: `unknown pka: ${pka}` };}
  const calc = new Uint8Array(await crypto.subtle.digest(hashAlg, pkBin));
  // encode to base64
  const b64 = btoa(String.fromCharCode(...calc));
  if (b64 !== pkd) {return { authenticated: false, error: 'pkd mismatch' };}
  return { authenticated: true, error: null };
}

/**
 * Core: validate one SEAL record (mirrors SealVerify).
 * `prevSig` carries { start, end } of the previous record's signature value.
 */
async function validateOneRecord(
  fileBytes: Uint8Array,
  rec: SealScanRecord,
  prevSig: { start: number; end: number } | null,
  opts: SealValidateOptions | undefined,
): Promise<SealValidationResult> {
  const f = rec.fields;
  const warnings: string[] = [];
  const result: SealValidationResult = {
    valid: false, // crypto validated
    auth: false, // signature authenticated
    revoked: false,
    status: 'Unverifiable',
    domain: f.d || '(unknown)',
    keyAlg: f.ka || 'rsa',
    sigFormat: f.sf || 'base64',
    timestamp: null,
    error: null,
    warnings,
    fields: f,
  };

  const fileLen = fileBytes.length;
  // Invariant: scanByFormat only yields records with an s= value (scanBlock
  // and the ZIP path both filter rawSigStart === -1), so no guard here.
  const sigValStart = rec.rawSigStart; // absolute
  const sigValEnd = rec.rawSigEnd; // absolute
  const prevStart = prevSig ? prevSig.start : 0;
  const prevEnd = prevSig ? prevSig.end : 0;

  // 1. ── Prepend/insertion attack warnings ────────────────────
  const bSpec = f.b || '';
  if (!bSpec.includes('F') && !bSpec.includes('P')) {
    warnings.push('SEAL record does not cover start of file — vulnerable to prepend attack');
  }
  if (prevSig && !bSpec.includes('P') && !bSpec.includes('F')) {
    warnings.push('SEAL record does not cover previous signature — vulnerable to insertion attack');
  }

  // 2. ── Decode the signature ─────────────────────────────────
  const { sigBytes, timestamp, error: sigErr } = decodeSig(f.s, f.sf);
  if (sigErr) {
    result.error = sigErr;
    result.status = 'Invalid/Malformed';
    return result;
  }
  if (!sigBytes || sigBytes.length === 0) {
    result.error = 'empty signature';
    result.status = 'Invalid/Malformed';
    return result;
  }
  result.timestamp = timestamp;

  // 3. ── Compute byte ranges ──────────────────────────────────
  const { ranges, error: rangeErr } = computeByteRanges(f.b || '~S,s~', fileLen, sigValStart, sigValEnd, prevStart, prevEnd);
  if (rangeErr) {
    result.error = rangeErr;
    result.status = 'Invalid/Malformed';
    return result;
  }
  if (!ranges || ranges.length === 0) {
    result.error = 'no bytes to hash (empty range)';
    result.status = 'Invalid/Malformed';
    return result;
  }

  // Spec §Validation Status: an exclusion range covering part of the SEAL
  // record itself (other than the signature) is a hard error — those field
  // bytes could be altered without detection. (Exclusions beyond the minimum
  // — Valid/Unauthenticated — are NOT auto-detected: knowing each format's
  // minimum exclusion (e.g. PNG CRC) requires FORMATS.md data we don't model.)
  const recStart = rec.recStart;
  const recAbsEnd = rec.recStart + rec.recEnd;
  for (const [gs, ge] of computeGaps(ranges, fileLen)) {
    const coversRecord =
      Math.max(gs, recStart) < Math.min(ge, sigValStart) || Math.max(gs, sigValEnd) < Math.min(ge, recAbsEnd);
    if (coversRecord) {
      result.error = 'exclusion range covers part of the SEAL record';
      result.status = 'Invalid/Unauthenticated';
      return result;
    }
  }

  // Convert range (f.b) to bytes and text
  f.byteRanges = ranges.map((r) => `${r[0]}-${r[1] - 1}`).join(', ');
  f.sigRange = `${sigValStart}-${sigValEnd - 1}`;
  {
    const ra = (f.b || '').split(',');
    const rs = ra.map((r) => r.split('~')[0]).join(',');
    const re = ra.map((r) => r.split('~')[1]).join(',');
    f.byteDesc = '';
    if (rs.includes('F')) {
      f.byteDesc = 'Start of file';
    } else if (rs.includes('P')) {
      f.byteDesc = 'Start of previous signature';
    } else if (rs.includes('p')) {
      f.byteDesc = 'End of previous signature';
    } else if (rs.includes('S')) {
      f.byteDesc = 'Start of signature';
    } else if (rs.includes('s')) {
      f.byteDesc = 'End of signature';
      // rs 'f' is unreachable: a range starting at fileLen always fails the
      // end<=fileLen bounds check, so no valid b= spec can start with 'f'.
    } else {
      f.byteDesc = 'Absolute offset';
    }
    f.byteDesc += ' to ';
    if (re.includes('f')) {
      f.byteDesc += 'end of file';
    } else if (re.includes('s')) {
      f.byteDesc += 'end of signature';
    } else if (re.includes('S')) {
      f.byteDesc += 'start of signature';
    } else if (re.includes('p')) {
      f.byteDesc += 'end of previous signature';
    } else if (re.includes('P')) {
      f.byteDesc += 'start of previous signature';
    } else if (re.includes('F')) {
      f.byteDesc += 'start of file';
    } else {
      f.byteDesc = 'Absolute offset';
    }

    // Verify the end-of-file coverage
    const lastRange = ranges[ranges.length - 1];
    if (lastRange[1] < fileLen) {
      f.byteDesc += '; SEAL record does not finalize the file, data may be appended';
    }
  }

  // 4. ── Primary digest ───────────────────────────────────────
  const da = f.da || 'sha256';
  const hashAlg = mapDigestAlg(da);
  if (!hashAlg) {
    result.error = `Unknown digest algorithm: ${da}`;
    result.status = 'Invalid/Malformed';
    return result;
  }

  // mapDigestAlg only emits WebCrypto-unsupported names for da=sha224 — fail
  // closed with the explicit why instead of letting crypto.subtle throw.
  if (hashAlg === 'SHA-224') {
    result.error = 'Verification error: WebCrypto has no SHA-224 (da=sha224 records are unverifiable)';
    result.status = 'Unverifiable';
    return result;
  }

  const { rawBytes: primaryRawBytes, digest: primaryDigest } = await hashRanges(fileBytes, ranges, hashAlg);

  // 5. ── Double digest (if date or id present) ────────────────
  // verifyInput = raw bytes to hand to crypto.subtle.verify()
  // digest      = the final computed hash (for debug display only)
  const { verifyInput, digest } = await doubleDigest(primaryRawBytes, primaryDigest, hashAlg, timestamp, f.id || null);

  // Expose the computed digest on the result for debugging (hex, lower-case).
  result.debugDigest = Array.from(digest)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  // 6. ── Inline public key path ───────────────────────────────
  let isInline = false;
  let pubKeyBin: Uint8Array | null = null;

  if (f.pk) {
    isInline = true;
    pubKeyBin = b64decode(f.pk);
  }

  // 7. ── DNS lookup and matching ──────────────────────────────
  if (!f.d) {
    result.error = 'No domain (d=) in SEAL record';
    result.status = 'Invalid/Malformed';
    return result;
  }

  const dnsName = `${f.d}`;

  let dnsRecords: DnsFields[] = [];
  if (opts && opts.dnsOverride) {
    // dnsOverride can be: string (raw TXT), object (pre-parsed fields), or array
    const ov = opts.dnsOverride;
    if (Array.isArray(ov)) {
      dnsRecords = ov
        .map((x) => (typeof x === 'string' ? parseDNSTXT(x) : asDnsFields(x)))
        .filter((x): x is DnsParsedFields => x !== null);
    } else {
      const parsed = typeof ov === 'string' ? parseDNSTXT(ov) : asDnsFields(ov);
      if (parsed) {dnsRecords = [parsed];}
    }
  } else if (opts && opts.dnsOverrideMap && opts.dnsOverrideMap[f.d]) {
    const ov = opts.dnsOverrideMap[f.d];
    if (Array.isArray(ov)) {
      dnsRecords = ov
        .map((x) => (typeof x === 'string' ? parseDNSTXT(x) : asDnsFields(x)))
        .filter((x): x is DnsParsedFields => x !== null);
    } else {
      const parsed = typeof ov === 'string' ? parseDNSTXT(ov) : asDnsFields(ov);
      if (parsed) {dnsRecords = [parsed];}
    }
  } else {
    dnsRecords = await dnsLookup(dnsName);
  }

  if (!dnsRecords || dnsRecords.length === 0) {
    result.error = `No SEAL DNS record found for ${dnsName}`;
    result.status = 'Unverifiable';
    return result;
  }

  // Try each DNS record until one validates — first-match-wins in DNS Answer
  // order (upstream parity). Order-dependence of revocation vs. validation is
  // spec-feedback item A1 (kelp-market plans/seal-spec-feedback.md).
  let globalRevoke: string | null = null;
  let globalRevokeDns: DnsFields | null = null;
  let lastError: string | null = null;
  let lastErrorDns: DnsFields | null = null;

  // Check every DNS record
  for (const dns of dnsRecords) {
    // Check field compatibility (seal=, ka=, uid=, kv=)
    if (!dnsRecordMatches(f, dns)) {continue;}

    // Check r= / p=revoke revocation BEFORE attempting crypto
    if (isRevoked(timestamp, dns)) {
      result.revoked = true;
      result.status = 'Invalid/Revoked';
      result.error = dns.p === 'revoke' || dns.r === 'revoke' || dns.r === '' ? 'domain default revoke' : 'public key revoked';
      result.matchedDNS = dns;
      return result;
    }

    // Check for key presence
    const dnsKey = dns.p || dns.pkd;
    if (!dnsKey) {
      // Record has no key and was not revoked by r=.
      // Save as potential global revoke if no other record provides a key.
      globalRevoke = 'domain default revoke';
      globalRevokeDns = dns;
      continue;
    }

    // Figure out which public key to use based on inline status

    // Inline path: authenticate the inline public key against DNS
    if (isInline) {
      // isInline ⇒ the record had pk= ⇒ pubKeyBin was assigned from it.
      const keyBin = pubKeyBin as Uint8Array;
      result.auth = false;
      if (dns.p === f.pk) {
        // Exact key match in DNS
        result.auth = true;
        result.matchedDNS = dns;
      } else {
        // Try pkd/pka digest authentication
        const { authenticated } = await inlineAuthenticate(keyBin, dns);
        if (authenticated) {
          result.auth = true;
        }
      }
    } else {
      // Not inline
      if (!dns.p && dns.pkd) {continue;} // skip inline-only TXT entries
      if (dns._pBin) {pubKeyBin = dns._pBin;}
      else {pubKeyBin = null;}
    }

    // Verify signature against DNS public key
    if (!pubKeyBin) {
      lastError = 'DNS record has no usable public key';
      lastErrorDns = dns;
      continue;
    }

    let ok = false;
    if (opts && opts.verifyOverride) {
      ok = true;
    } else {
      try {
        ok = await verifySignature(pubKeyBin, sigBytes, verifyInput, f.ka, da);
      } catch (e) {
        lastError = `Verification error: ${e instanceof Error ? e.message : String(e)}`;
        lastErrorDns = dns;
        continue;
      }
    }

    if (!ok) {
      lastError = 'signature mismatch';
      lastErrorDns = dns;
      continue;
    }

    // ✓ Valid!
    result.valid = true;
    if (!isInline) {result.auth = true;}
    result.error = null;
    result.matchedDNS = dns;
    if (!result.auth) {
      // Inline pk= validated cryptographically but the key is not bound to the domain.
      result.status = 'Unattributable';
    } else if (suspectDateRevoke(timestamp, dns)) {
      result.status = 'Valid/Suspect';
      warnings.push('key was date-revoked after signing — corroborate against an independent proof of existence');
    } else {
      result.status = 'Valid';
    }
    return result;
  }

  // No DNS record matched
  if (globalRevoke) {
    result.revoked = true;
    result.status = 'Invalid/Revoked';
    result.error = globalRevoke;
    result.matchedDNS = globalRevokeDns;
  } else {
    // Only reached with valid=false: the valid=true path returns early above.
    result.error = lastError || 'could not validate against any DNS record';
    result.status = lastError === 'signature mismatch' ? 'Invalid/Tampered' : 'Unverifiable';
    result.matchedDNS = lastErrorDns;
  }
  return result;
}

/** Pre-parsed override object: already DNS-fields-shaped by contract. */
const asDnsFields = (ov: SealDnsOverride): DnsFields => ov as DnsFields;

/** Validate all SEAL records found in a file buffer. */
export async function validateBuffer(buffer: ArrayBuffer | Uint8Array, filename?: string, opts: SealValidateOptions = {}): Promise<SealValidatorResult> {
  const bytes = u8(buffer);
  const recs = scanByFormat(bytes);

  if (recs.length === 0) {
    return [
      {
        valid: false,
        auth: false,
        revoked: false,
        status: 'Unverifiable',
        domain: '',
        keyAlg: '',
        sigFormat: '',
        timestamp: null,
        filename: filename || '(unknown)',
        error: 'No SEAL record found in file',
        warnings: [],
        fields: {},
      },
    ];
  }

  const results: SealValidationResult[] = [];
  let prevSig: { start: number; end: number } | null = null; // tracks previous signature value position

  for (let i = 0; i < recs.length; i++) {
    const rec = recs[i];
    // rec.bytes is the coordinate space (whole file, or zip sub-file)
    const r = await validateOneRecord(rec.bytes, rec, prevSig, opts);
    r.filename = filename || '(unknown)';
    r.recordIndex = i + 1;
    r.recordCount = recs.length;

    // External files (spec §External File Support): check when the record
    // references any and the caller supplied a reader.
    const fieldKeys = Object.keys(rec.fields);
    if (opts.externalFileReader && fieldKeys.some((k) => k.startsWith('ext.') || k.startsWith('extd.'))) {
      r.externalFiles = await checkExternalFiles(rec.fields, opts.externalFileReader, rec.duplicateFields);
      if (!r.valid || r.revoked) {
        r.warnings.push('SEAL signature is invalid. External files are unverifiable.');
      }
    }

    results.push(r);

    // Update previous-sig pointer for the next iteration
    prevSig = { start: rec.rawSigStart, end: rec.rawSigEnd };
  }

  return results;
}
