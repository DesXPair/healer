/**
 * SentinelHeal Zero-Dependency Error Interceptor for Next.js & Node.js
 *
 * Usage in Next.js (App Router):
 *   1. Enable `experimental.instrumentationHook = true;` in next.config.js (Next 14) or default in Next 15.
 *   2. Place this file at the root or under `src/instrumentation.ts`.
 *
 * Usage in pure Node.js / Express:
 *   import { registerSentinel } from "./instrumentation";
 *   registerSentinel({ gitRemote: "github.com/my-org/my-app" });
 */

import http from "node:http";
import net from "node:net";
import fs from "node:fs";

export interface SentinelConfig {
  gitRemote?: string;
  sentinelUrl?: string;
  socketPath?: string;
  environment?: string;
  containerName?: string;
  ingestKey?: string;
}

const DEFAULT_CONFIG: SentinelConfig = {
  gitRemote:
    process.env.SENTINEL_GIT_REMOTE ||
    (process.env.VERCEL_GIT_REPO_OWNER
      ? `github.com/${process.env.VERCEL_GIT_REPO_OWNER}/${process.env.VERCEL_GIT_REPO_SLUG}`
      : undefined),
  sentinelUrl: process.env.SENTINEL_VPS_URL || "http://127.0.0.1:49210",
  socketPath: process.env.SENTINEL_SOCKET_PATH || "/run/sentinel-healer/ingest.sock",
  environment: process.env.NODE_ENV || "production",
  containerName: process.env.HOSTNAME || "node-app",
  ingestKey: process.env.SENTINEL_INGEST_KEY || undefined,
};

/**
 * Sends error report non-blockingly to SentinelHeal host daemon.
 */
export function reportErrorToSentinel(error: unknown, config: SentinelConfig = DEFAULT_CONFIG): void {
  try {
    const errObj = error instanceof Error ? error : new Error(String(error));
    const payload = JSON.stringify({
      exception_type: errObj.name || "Error",
      message: errObj.message || "Unknown error",
      stack_trace: errObj.stack || String(error),
      git_remote: config.gitRemote,
      container_name: config.containerName,
      environment: config.environment,
      metadata: {
        platform: process.platform,
        node_version: process.version,
        pid: process.pid,
      },
    });

    // 1. Prefer local Unix Domain Socket if available
    if (config.socketPath && fs.existsSync(config.socketPath)) {
      const client = net.createConnection({ path: config.socketPath }, () => {
        client.write(payload);
        client.end();
      });
      client.on("error", () => {
        // Silently ignore to never disrupt application
      });
      client.setTimeout(2000, () => client.destroy());
      return;
    }

    // 2. Fallback to loopback HTTP
    const targetUrl = new URL(`${(config.sentinelUrl || "http://127.0.0.1:49210").replace(/\/$/, "")}/api/v1/ingest`);
    const headers: Record<string, string | number> = {
      "Content-Type": "application/json",
      "Content-Length": Buffer.byteLength(payload),
    };
    const effectiveIngestKey = config.ingestKey || process.env.SENTINEL_INGEST_KEY;
    if (effectiveIngestKey) {
      headers["X-Sentinel-Ingest-Key"] = effectiveIngestKey;
    }

    const req = http.request(
      {
        hostname: targetUrl.hostname,
        port: targetUrl.port || 80,
        path: targetUrl.pathname,
        method: "POST",
        headers,
        timeout: 2000,
      },
      (res) => {
        res.resume(); // Drain stream
      }
    );

    req.on("error", () => {
      // Fire-and-forget: fail silently so application runtime is unaffected
    });
    req.write(payload);
    req.end();
  } catch {
    // Non-blocking fail-safe
  }
}

/**
 * Registers global Node.js process error interceptors.
 */
export function register(config?: SentinelConfig): void {
  const mergedConfig = { ...DEFAULT_CONFIG, ...(config || {}) };

  // Intercept uncaught exceptions
  process.on("uncaughtException", (error) => {
    reportErrorToSentinel(error, mergedConfig);
  });

  // Intercept unhandled promise rejections
  process.on("unhandledRejection", (reason) => {
    reportErrorToSentinel(reason, mergedConfig);
  });

  console.log("[SentinelHeal] Node.js runtime interceptor registered.");
}
