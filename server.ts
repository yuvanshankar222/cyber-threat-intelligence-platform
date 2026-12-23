import express from 'express';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { createApiApp, seedInitialState } from './server/app';
import { loadConfig } from './server/config';
import { createDataStore } from './server/db';
import { logger } from './server/logger';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function start() {
  const config = loadConfig();
  const store = await createDataStore(config.mongoUri);
  const initialModel = await seedInitialState(store, config);

  const { app, collectNow, streamHub } = createApiApp(store, config, initialModel);

  // If no indicators exist yet in memory/fresh DB, perform one initial DEMO/live collection
  // so newly launched dashboards show real pipeline output right away.
  const existing = await store.listIndicators({ page: 1, limit: 1 });
  if (existing.total === 0) {
    try {
      await collectNow();
    } catch (err) {
      logger.warn('Initial feed collection failed', {
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  let schedulerTimer: NodeJS.Timeout | null = null;
  if (config.enableBackgroundScheduler) {
    schedulerTimer = setInterval(() => {
      collectNow().catch((err) => {
        logger.error('Scheduled feed collection failed', {
          error: err instanceof Error ? err.message : String(err),
        });
      });
    }, config.schedulerIntervalMs);
    logger.info('Background feed scheduler enabled', { intervalMs: config.schedulerIntervalMs });
  }

  if (config.isProd) {
    const distDir = path.resolve(__dirname, fs.existsSync(path.resolve(__dirname, 'index.html')) ? '.' : 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  const server = app.listen(config.port, '0.0.0.0', () => {
    logger.info('Sentinel Grid server listening', {
      port: config.port,
      env: config.nodeEnv,
      storageMode: store.mode,
    });
  });

  const shutdown = async (signal: string) => {
    logger.info('Shutting down server', { signal });
    if (schedulerTimer) clearInterval(schedulerTimer);
    streamHub.closeAll();
    server.close(async () => {
      await store.close();
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };

  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
}

start().catch((err) => {
  logger.error('Fatal startup error', { error: err instanceof Error ? err.message : String(err) });
  process.exit(1);
});
