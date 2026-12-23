import net from 'net';
import type { IndicatorType } from '../src/types';

export interface ParsedIndicator {
  value: string;
  type: IndicatorType;
  key: string; // canonical deduplication key
}

export interface RawIndicatorInput {
  value: string;
  hintType?: string;
}

const MD5_RE = /^[a-f0-9]{32}$/;
const SHA1_RE = /^[a-f0-9]{40}$/;
const SHA256_RE = /^[a-f0-9]{64}$/;
const DOMAIN_RE = /^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

/**
 * Refangs common threat-intel defanged notations (hxxp, [.], [:], etc.)
 */
export function refang(input: string): string {
  return input
    .trim()
    .replace(/^hxxps:\/\//i, 'https://')
    .replace(/^hxxp:\/\//i, 'http://')
    .replace(/\[\.\]/g, '.')
    .replace(/\(\.\)/g, '.')
    .replace(/\[:\]/g, ':')
    .replace(/\[\/\]/g, '/')
    .replace(/,$/g, '')
    .trim();
}

export function isValidIpv4(value: string): boolean {
  return net.isIPv4(value);
}

export function isValidIpv6(value: string): boolean {
  return net.isIPv6(value);
}

export function isPrivateOrReservedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    const [a, b, c] = parts;
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    // RFC 5737 documentation ranges
    if (a === 192 && b === 0 && c === 2) return true;
    if (a === 198 && b === 51 && c === 100) return true;
    if (a === 203 && b === 0 && c === 113) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    return (
      lower === '::1' ||
      lower === '::' ||
      lower.startsWith('fc') ||
      lower.startsWith('fd') ||
      lower.startsWith('fe80') ||
      lower.startsWith('2001:db8')
    );
  }
  return false;
}

/**
 * Normalizes and validates a single indicator (IP, URL, domain, or MD5/SHA1/SHA256 hash).
 * Returns null if invalid or unsupported.
 */
export function normalizeIndicator(raw: string): ParsedIndicator | null {
  if (typeof raw !== 'string') return null;
  let cleaned = refang(raw);
  if (!cleaned || cleaned.length > 2048) return null;

  // Strip surrounding angle brackets or quotes
  cleaned = cleaned.replace(/^[<>"']+|[<>"']+$/g, '').trim();
  if (!cleaned) return null;

  // Hashes (case-insensitive hex)
  const lower = cleaned.toLowerCase();
  if (SHA256_RE.test(lower)) {
    return { value: lower, type: 'hash_sha256', key: `hash_sha256:${lower}` };
  }
  if (SHA1_RE.test(lower)) {
    return { value: lower, type: 'hash_sha1', key: `hash_sha1:${lower}` };
  }
  if (MD5_RE.test(lower)) {
    return { value: lower, type: 'hash_md5', key: `hash_md5:${lower}` };
  }

  // IP addresses (strip optional brackets for IPv6)
  const ipCandidate = cleaned.replace(/^\[|\]$/g, '');
  if (isValidIpv4(ipCandidate)) {
    return { value: ipCandidate, type: 'ip', key: `ip:${ipCandidate}` };
  }
  if (isValidIpv6(ipCandidate)) {
    const normalizedV6 = ipCandidate.toLowerCase();
    return { value: normalizedV6, type: 'ip', key: `ip:${normalizedV6}` };
  }

  // URLs (http/https only)
  if (/^https?:\/\//i.test(cleaned)) {
    try {
      const parsed = new URL(cleaned);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
      parsed.hostname = parsed.hostname.toLowerCase();
      parsed.hash = '';
      if (
        (parsed.protocol === 'http:' && parsed.port === '80') ||
        (parsed.protocol === 'https:' && parsed.port === '443')
      ) {
        parsed.port = '';
      }
      // Normalize redundant trailing slash on root path only when no query
      let normalizedUrl = parsed.toString();
      if (parsed.pathname === '/' && !parsed.search && normalizedUrl.endsWith('/')) {
        normalizedUrl = normalizedUrl.slice(0, -1);
      }
      return { value: normalizedUrl, type: 'url', key: `url:${normalizedUrl}` };
    } catch {
      return null;
    }
  }

  // Domains
  const domainCandidate = lower.replace(/\.$/, '').replace(/^www\./, '');
  if (DOMAIN_RE.test(domainCandidate)) {
    return { value: domainCandidate, type: 'domain', key: `domain:${domainCandidate}` };
  }

  return null;
}

/**
 * Deduplicates an array of raw items using a custom extractor, preserving order and
 * tracking invalid/duplicate counts.
 */
export function normalizeAndDedupe<T>(
  items: T[],
  getValue: (item: T) => string,
  merge?: (existing: T, incoming: T) => T,
): {
  unique: Array<{ parsed: ParsedIndicator; item: T }>;
  invalidCount: number;
  duplicateCount: number;
} {
  const byKey = new Map<string, { parsed: ParsedIndicator; item: T }>();
  let invalidCount = 0;
  let duplicateCount = 0;

  for (const item of items) {
    const parsed = normalizeIndicator(getValue(item));
    if (!parsed) {
      invalidCount += 1;
      continue;
    }
    const existing = byKey.get(parsed.key);
    if (existing) {
      duplicateCount += 1;
      if (merge) {
        existing.item = merge(existing.item, item);
      }
    } else {
      byKey.set(parsed.key, { parsed, item });
    }
  }

  return {
    unique: Array.from(byKey.values()),
    invalidCount,
    duplicateCount,
  };
}
