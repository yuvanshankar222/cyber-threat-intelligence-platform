import crypto from 'crypto';
import dotenv from 'dotenv';

dotenv.config();

const generatedSessionSecret = crypto.randomBytes(32).toString('hex');

export interface AppConfig {
  port: number;
  nodeEnv: string;
  isProd: boolean;
  appUrl: string;
  mongoUri: string;
  sessionSecret: string;
  sessionTtlMs: number;
  adminEmail: string;
  adminPassword: string;
  cronToken: string;
  otxKey: string;
  abuseIpDbKey: string;
  virusTotalKey: string;
  shodanKey: string;
  greyNoiseKey: string;
  enableBackgroundScheduler: boolean;
  schedulerIntervalMs: number;
  hasExplicitSessionSecret: boolean;
}

export function loadConfig(): AppConfig {
  const nodeEnv = process.env.NODE_ENV || 'development';
  const rawSessionSecret = (process.env.SESSION_SECRET || '').trim();
  const parsedPort = Number(process.env.PORT || 3000);

  return {
    port: Number.isFinite(parsedPort) && parsedPort > 0 ? parsedPort : 3000,
    nodeEnv,
    isProd: nodeEnv === 'production',
    appUrl: (process.env.APP_URL || '').trim(),
    mongoUri: (process.env.MONGODB_URI || '').trim(),
    sessionSecret: rawSessionSecret || generatedSessionSecret,
    hasExplicitSessionSecret: Boolean(rawSessionSecret),
    sessionTtlMs: 12 * 60 * 60 * 1000, // 12 hours
    adminEmail: (process.env.ADMIN_EMAIL || '').trim().toLowerCase(),
    adminPassword: process.env.ADMIN_PASSWORD || '',
    cronToken: (process.env.CRON_TOKEN || '').trim(),
    otxKey: (process.env.OTX_KEY || '').trim(),
    abuseIpDbKey: (process.env.ABUSEIPDB_KEY || '').trim(),
    virusTotalKey: (process.env.VIRUSTOTAL_KEY || '').trim(),
    shodanKey: (process.env.SHODAN_KEY || '').trim(),
    greyNoiseKey: (process.env.GREYNOISE_KEY || '').trim(),
    enableBackgroundScheduler: process.env.ENABLE_BACKGROUND_SCHEDULER === 'true',
    schedulerIntervalMs: 60 * 60 * 1000, // 1 hour
  };
}
