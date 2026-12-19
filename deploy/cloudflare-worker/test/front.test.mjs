// The front against local TCP servers, run in workerd by wrangler's dev
// server: bytes go through unchanged both ways, a wrong path is refused,
// and with MOUSSE_RELAY_BIN set a real relay's TLS handshake runs through.

import { test, after } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import tls from "node:tls";
import { Duplex } from "node:stream";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { unstable_startWorker } from "wrangler";
import WebSocket from "ws";

const cleanups = [];
after(async () => {
  for (const c of cleanups.reverse()) await c();
});

async function listen(server) {
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  cleanups.push(() => new Promise((r) => server.close(r)));
  return server.address().port;
}

async function front(port, extraBindings = {}) {
  const worker = await unstable_startWorker({
    config: new URL("../wrangler.toml", import.meta.url).pathname.replace(/^\/(\w:)/, "$1"),
    bindings: {
      RELAY_HOST: { type: "plain_text", value: "127.0.0.1" },
      RELAY_PORT: { type: "plain_text", value: String(port) },
      FRONT_PATH: { type: "plain_text", value: "relay" },
      ...extraBindings,
    },
    dev: { server: { port: 0 }, inspector: false },
  });
  cleanups.push(() => worker.dispose());
  const url = await worker.url;
  return `ws://${url.host}`;
}

function open(url) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    ws.binaryType = "nodebuffer";
    ws.once("open", () => resolve(ws));
    ws.once("unexpected-response", (_req, res) => reject(new Error(`status ${res.statusCode}`)));
    ws.once("error", reject);
  });
}

test("bytes pass through unchanged both ways", async () => {
  const port = await listen(net.createServer((s) => s.pipe(s)));
  const ws = await open(`${await front(port)}/relay`);
  const sent = Buffer.alloc(200_000).map((_, i) => i % 251);
  const got = [];
  let n = 0;
  const all = new Promise((r) =>
    ws.on("message", (m) => {
      got.push(m);
      n += m.length;
      if (n >= sent.length) r();
    }),
  );
  for (let i = 0; i < sent.length; i += 16384) ws.send(sent.subarray(i, i + 16384));
  await all;
  assert.deepEqual(Buffer.concat(got), sent);
  ws.close();
});

test("another path is refused", async () => {
  const port = await listen(net.createServer((s) => s.end()));
  await assert.rejects(open(`${await front(port)}/other`), /status 404/);
});

test("/plus is refused when PLUS_HOST is unset or blank", async () => {
  const port = await listen(net.createServer((s) => s.end()));
  await assert.rejects(open(`${await front(port)}/plus`), /status 404/);
  const blank = await front(port, { PLUS_HOST: { type: "plain_text", value: "   " } });
  await assert.rejects(open(`${blank}/plus`), /status 404/);
});

test("/plus pipes bytes to PLUS_HOST:PLUS_PORT", async () => {
  const relayPort = await listen(net.createServer((s) => s.end()));
  const plusPort = await listen(net.createServer((s) => {
    s.on("data", (chunk) => s.write(Buffer.concat([Buffer.from("plus:"), chunk])));
  }));
  const base = await front(relayPort, {
    PLUS_HOST: { type: "plain_text", value: "127.0.0.1" },
    PLUS_PORT: { type: "plain_text", value: String(plusPort) },
  });
  const ws = await open(`${base}/plus`);
  const reply = new Promise((r) => ws.once("message", r));
  ws.send(Buffer.from("hello"));
  assert.equal((await reply).toString(), "plus:hello");
  ws.close();
});

test("/plus returns 500 when PLUS_PORT is invalid", async () => {
  const port = await listen(net.createServer((s) => s.end()));
  const base = await front(port, {
    PLUS_HOST: { type: "plain_text", value: "127.0.0.1" },
    PLUS_PORT: { type: "plain_text", value: "not-a-port" },
  });
  await assert.rejects(open(`${base}/plus`), /status 500/);
});

test("a relay's TLS runs through the front", { skip: !process.env.MOUSSE_RELAY_BIN }, async () => {
  const state = mkdtempSync(join(tmpdir(), "front-relay-"));
  cleanups.push(() => rmSync(state, { recursive: true, force: true }));
  const bin = process.env.MOUSSE_RELAY_BIN;
  const port = await new Promise((resolve, reject) => {
    const probe = net.createServer().listen(0, "127.0.0.1", () => {
      const p = probe.address().port;
      probe.close(() => resolve(p));
    });
    probe.on("error", reject);
  });
  const init = spawn(bin, ["--state", state, "init", "--public", `127.0.0.1:${port}`]);
  await new Promise((r) => init.on("exit", r));
  const relay = spawn(bin, ["--state", state, "run", "--listen", `127.0.0.1:${port}`, "--udp-port", "0"]);
  cleanups.push(() => relay.kill());
  for (let i = 0; i < 50; i++) {
    const up = await new Promise((r) => {
      const s = net.connect(port, "127.0.0.1", () => { s.destroy(); r(true); });
      s.on("error", () => r(false));
    });
    if (up) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  const ws = await open(`${await front(port)}/relay`);
  const stream = new Duplex({
    read() {},
    write(chunk, _enc, cb) { ws.send(chunk, cb); },
  });
  ws.on("message", (m) => stream.push(m));
  ws.on("close", () => stream.push(null));
  const cert = await new Promise((resolve, reject) => {
    const t = tls.connect({
      socket: stream,
      rejectUnauthorized: false,
      ALPNProtocols: ["http/1.1"],
      minVersion: "TLSv1.3",
    });
    t.once("secureConnect", () => resolve({ alpn: t.alpnProtocol, cert: t.getPeerCertificate() }));
    t.once("error", reject);
  });
  assert.equal(cert.alpn, "http/1.1");
  assert.ok(cert.cert.raw?.length > 0, "the relay presented its certificate");
  ws.close();
});
