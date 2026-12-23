import type { Request, Response } from 'express';
import type { AlertRecord, FeedStatusRecord, IndicatorRecord } from '../src/types';

export type ThreatStreamEvent =
  | {
      type: 'connected';
      timestamp: string;
      activeClients: number;
    }
  | {
      type: 'indicator:upserted';
      timestamp: string;
      isNew: boolean;
      indicator: IndicatorRecord;
    }
  | {
      type: 'alert:created' | 'alert:updated';
      timestamp: string;
      alert: AlertRecord;
    }
  | {
      type: 'feed:status';
      timestamp: string;
      feed: FeedStatusRecord;
    };

/**
 * Lightweight in-process Server-Sent Events (SSE) broadcaster.
 * Keeps real server-authoritative events pushed to authenticated clients
 * over standard HTTPS without WebSocket upgrade complexity on Cloud Run.
 */
export class ThreatStreamHub {
  private clients = new Set<Response>();

  get clientCount(): number {
    return this.clients.size;
  }

  subscribe(req: Request, res: Response): void {
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    this.clients.add(res);

    const welcome: ThreatStreamEvent = {
      type: 'connected',
      timestamp: new Date().toISOString(),
      activeClients: this.clients.size,
    };
    this.sendTo(res, welcome);

    const heartbeat = setInterval(() => {
      if (res.writableEnded || res.destroyed) {
        cleanup();
        return;
      }
      res.write(`: heartbeat ${Date.now()}\n\n`);
    }, 20_000);

    const cleanup = () => {
      clearInterval(heartbeat);
      this.clients.delete(res);
    };

    req.on('close', cleanup);
    req.on('aborted', cleanup);
    res.on('error', cleanup);
  }

  broadcast(event: ThreatStreamEvent): void {
    if (this.clients.size === 0) return;
    const payload = `event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`;
    for (const res of Array.from(this.clients)) {
      if (res.writableEnded || res.destroyed) {
        this.clients.delete(res);
        continue;
      }
      try {
        res.write(payload);
      } catch {
        this.clients.delete(res);
      }
    }
  }

  closeAll(): void {
    for (const res of Array.from(this.clients)) {
      try {
        res.end();
      } catch {
        // ignore closed sockets
      }
    }
    this.clients.clear();
  }

  private sendTo(res: Response, event: ThreatStreamEvent): void {
    try {
      res.write(`event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`);
    } catch {
      this.clients.delete(res);
    }
  }
}
