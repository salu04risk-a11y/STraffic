import express from 'express';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const FASTAPI_BACKEND_URL = (process.env.STRAFFIC_API_URL || 'http://127.0.0.1:8000').replace(/\/$/, '');

async function createServer() {
  const app = express();
  app.use(express.json({ limit: '4mb' }));

  // Health & bridge metadata endpoint
  app.get('/api/bridge/status', async (req, res) => {
    const overrideBase = typeof req.headers['x-straffic-backend'] === 'string'
      ? req.headers['x-straffic-backend'].replace(/\/$/, '')
      : FASTAPI_BACKEND_URL;

    let parsed: URL;
    try {
      parsed = new URL(overrideBase);
    } catch {
      return res.status(200).json({
        bridgeOnline: true,
        fastApiConnected: false,
        fastApiUrl: overrideBase,
        message: 'Invalid backend URL.',
      });
    }

    const allowedHosts = new Set(['127.0.0.1', 'localhost', '::1']);
    if (!allowedHosts.has(parsed.hostname)) {
      return res.status(200).json({
        bridgeOnline: true,
        fastApiConnected: false,
        fastApiUrl: overrideBase,
        message: 'Bridge only probes loopback FastAPI hosts (127.0.0.1 / localhost).',
      });
    }

    const targetUrl = `${overrideBase}/api/v1/health`;
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 1500);
      const upstream = await fetch(targetUrl, { signal: controller.signal });
      clearTimeout(timeout);

      if (!upstream.ok) {
        return res.status(200).json({
          bridgeOnline: true,
          fastApiConnected: false,
          fastApiUrl: overrideBase,
          statusCode: upstream.status,
          message: `FastAPI not active on ${overrideBase} (HTTP ${upstream.status}). Operating in Sandbox Simulation / PCAP Inspection mode.`,
        });
      }

      const payload = await upstream.json();
      if (!payload || typeof payload.sqlite_ready !== 'boolean') {
        return res.status(200).json({
          bridgeOnline: true,
          fastApiConnected: false,
          fastApiUrl: overrideBase,
          message: `Port ${parsed.port || 80} responded with a non-STRAFFIC service. Operating in Sandbox Simulation / PCAP Inspection mode.`,
        });
      }

      return res.status(200).json({
        bridgeOnline: true,
        fastApiConnected: true,
        fastApiUrl: overrideBase,
        backendInfo: payload,
      });
    } catch {
      return res.status(200).json({
        bridgeOnline: true,
        fastApiConnected: false,
        fastApiUrl: overrideBase,
        message: 'Python FastAPI backend is not reachable. Operating in Sandbox Simulation / PCAP Inspection mode.',
      });
    }
  });

  // Transparent proxy to Python FastAPI backend (/api/v1/*) when running locally on Windows
  app.use('/api/v1', async (req, res) => {
    const overrideBase = typeof req.headers['x-straffic-backend'] === 'string'
      ? req.headers['x-straffic-backend'].replace(/\/$/, '')
      : FASTAPI_BACKEND_URL;

    // Only allow localhost / loopback proxy targets to prevent SSRF
    let parsed: URL;
    try {
      parsed = new URL(overrideBase);
    } catch {
      return res.status(400).json({ error: 'Invalid backend URL.' });
    }
    const allowedHosts = new Set(['127.0.0.1', 'localhost', '::1']);
    if (!allowedHosts.has(parsed.hostname)) {
      return res.status(403).json({
        error: 'Bridge proxy only forwards to loopback FastAPI hosts (127.0.0.1 / localhost).',
      });
    }

    const upstreamUrl = `${overrideBase}/api/v1${req.url}`;
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 4000);
      const hasBody = req.method !== 'GET' && req.method !== 'HEAD';
      const upstream = await fetch(upstreamUrl, {
        method: req.method,
        headers: {
          'Content-Type': 'application/json',
        },
        body: hasBody ? JSON.stringify(req.body ?? {}) : undefined,
        signal: controller.signal,
      });
      clearTimeout(timeout);

      const contentType = upstream.headers.get('content-type') || 'application/json';
      const text = await upstream.text();
      res.status(upstream.status).type(contentType).send(text);
    } catch {
      res.status(503).json({
        connected: false,
        backendUrl: overrideBase,
        error: 'Python FastAPI service is offline. Start backend/app/main.py locally to enable live engine operations.',
      });
    }
  });

  const isProd = process.env.NODE_ENV === 'production' && fs.existsSync(path.join(__dirname, 'dist'));
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`STRAFFIC UI & FastAPI Bridge listening on http://localhost:${PORT}`);
  });
}

createServer();
