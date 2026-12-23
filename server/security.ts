import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import type { NextFunction, Request, Response } from 'express';
import { rateLimit } from 'express-rate-limit';
import * as OTPAuth from 'otpauth';
import QRCode from 'qrcode';
import type { Role, UserPublic } from '../src/types';
import type { AppConfig } from './config';
import { type DataStore, type StoredSession, toUserPublic } from './db';

export const SESSION_COOKIE_NAME = 'sg_session';
export const BCRYPT_ROUNDS = 12;

export interface AuthenticatedRequest extends Request {
  authUser?: UserPublic;
  authSession?: StoredSession;
  rawSessionToken?: string;
}

export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, BCRYPT_ROUNDS);
}

export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  return bcrypt.compare(password, hash);
}

export function hashSessionToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function generateRandomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function timingSafeEqualString(a: string, b: string): boolean {
  if (!a || !b) return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export async function generateTotpSetup(email: string): Promise<{
  secret: string;
  otpauthUrl: string;
  qrDataUrl: string;
}> {
  const totp = new OTPAuth.TOTP({
    issuer: 'Sentinel Grid',
    label: email,
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
  });
  const secret = totp.secret.base32;
  const otpauthUrl = totp.toString();
  const qrDataUrl = await QRCode.toDataURL(otpauthUrl, {
    width: 220,
    margin: 2,
    color: { dark: '#0F172A', light: '#FFFFFF' },
  });
  return { secret, otpauthUrl, qrDataUrl };
}

export function verifyTotpCode(secretBase32: string, code: string): boolean {
  const cleaned = (code || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(cleaned)) return false;
  try {
    const totp = new OTPAuth.TOTP({
      issuer: 'Sentinel Grid',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(secretBase32),
    });
    const delta = totp.validate({ token: cleaned, window: 1 });
    return delta !== null;
  } catch {
    return false;
  }
}

export function isHttpsRequest(req: Request, config: AppConfig): boolean {
  if (config.isProd) return true;
  if (req.secure) return true;
  const proto = req.headers['x-forwarded-proto'];
  if (typeof proto === 'string' && proto.split(',')[0].trim() === 'https') return true;
  return false;
}

export function setSessionCookie(req: Request, res: Response, token: string, config: AppConfig): void {
  const secure = isHttpsRequest(req, config);
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    `Path=/`,
    `HttpOnly`,
    `Max-Age=${Math.floor(config.sessionTtlMs / 1000)}`,
  ];
  if (secure) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    // Allow local HTTP testing while keeping HttpOnly protection
    parts.push('SameSite=Lax');
  }
  res.append('Set-Cookie', parts.join('; '));
}

export function clearSessionCookie(req: Request, res: Response, config: AppConfig): void {
  const secure = isHttpsRequest(req, config);
  const parts = [
    `${SESSION_COOKIE_NAME}=`,
    `Path=/`,
    `HttpOnly`,
    `Max-Age=0`,
  ];
  if (secure) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.append('Set-Cookie', parts.join('; '));
}

export function verifySameOriginOrHeader(req: Request): boolean {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return true;

  const origin = req.headers.origin;
  const forwardedHost = req.headers['x-forwarded-host'];
  const host = (typeof forwardedHost === 'string' ? forwardedHost.split(',')[0] : req.headers.host || '').trim();

  if (origin && host) {
    try {
      const originHost = new URL(origin).host;
      if (originHost === host) return true;
      // Allow localhost / 127.0.0.1 pairing in dev
      if (
        (originHost.startsWith('localhost:') || originHost.startsWith('127.0.0.1:')) &&
        (host.startsWith('localhost:') || host.startsWith('127.0.0.1:'))
      ) {
        return true;
      }
      return false;
    } catch {
      return false;
    }
  }

  // Non-browser API clients / tests without Origin header must send X-Requested-With
  return Boolean(req.headers['x-requested-with'] || !origin);
}

export function createAuthMiddleware(store: DataStore) {
  return async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    try {
      const rawToken = req.cookies?.[SESSION_COOKIE_NAME];
      if (!rawToken || typeof rawToken !== 'string') {
        res.status(401).json({ error: 'Authentication required.' });
        return;
      }
      const tokenHash = hashSessionToken(rawToken);
      const session = await store.getSession(tokenHash);
      if (!session) {
        res.status(401).json({ error: 'Session expired or invalid.' });
        return;
      }
      const user = await store.getUserById(session.userId);
      if (!user) {
        await store.deleteSession(tokenHash);
        res.status(401).json({ error: 'Account no longer exists.' });
        return;
      }
      req.authSession = session;
      req.authUser = toUserPublic(user);
      req.rawSessionToken = rawToken;
      next();
    } catch (err) {
      next(err);
    }
  };
}

export function requireTotpVerified(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  if (!req.authSession?.totpVerified) {
    res.status(403).json({ error: 'Two-factor authentication verification required.', requiresTotp: true });
    return;
  }
  next();
}

export function requireCsrf(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    next();
    return;
  }
  if (!verifySameOriginOrHeader(req)) {
    res.status(403).json({ error: 'Cross-origin request rejected.' });
    return;
  }
  const headerToken = req.headers['x-csrf-token'];
  const expectedToken = req.authSession?.csrfToken;
  if (typeof headerToken !== 'string' || !expectedToken || !timingSafeEqualString(headerToken, expectedToken)) {
    res.status(403).json({ error: 'Invalid or missing CSRF token.' });
    return;
  }
  next();
}

export function requireRole(...allowedRoles: Role[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    const role = req.authUser?.role;
    if (!role || !allowedRoles.includes(role)) {
      res.status(403).json({ error: `Forbidden. Requires role: ${allowedRoles.join(' or ')}.` });
      return;
    }
    next();
  };
}

export function createRateLimiters() {
  const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 40,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many authentication attempts. Please try again shortly.' },
  });

  const apiLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 240,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Rate limit exceeded. Slow down requests.' },
  });

  const collectLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 15,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Feed collection rate limit reached. Wait before retrying.' },
  });

  return { authLimiter, apiLimiter, collectLimiter };
}

export function extractClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-host'] ? req.headers['x-forwarded-for'] : undefined;
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0].trim();
  }
  return req.ip || req.socket.remoteAddress || '';
}
