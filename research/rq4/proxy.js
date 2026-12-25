#!/usr/bin/env node
/**
 * RQ4 fault-injection proxy — EXPERIMENT ONLY, never loaded by product code.
 *
 * Sits between the Core API's real ioredis client and the real Redis server,
 * so failures are injected at the client boundary with both ends genuine.
 * PROTOCOL.md P4's boundary note: "The failure is injected at the client, not
 * simulated by mocking the limiter. Mocking the store tests the mock."
 *
 * Mode is read from a control file every 100 ms:
 *
 *   pass       transparent TCP pipe
 *   refuse     listener closed and live sockets destroyed — the client sees
 *              ECONNRESET on the open connection and ECONNREFUSED on retry
 *   stall      accept, buffer client bytes, forward nothing, reply nothing —
 *              the client's commands hang with no error anywhere
 *   midwindow  pipe normally until an INCR is seen; forward it, wait for
 *              Redis' reply, then destroy the client socket WITHOUT the reply
 *              — the counter was written, the response was lost
 *
 * Resume (back to `pass`) flushes buffered bytes, so "time to recovery" is
 * measurable without restarting anything.
 */
const net = require("net");
const fs = require("fs");

const CONTROL = process.env.RQ4_CONTROL || "/control/mode";
const PORT = Number(process.env.RQ4_PORT || 6399);
const UPSTREAM_HOST = process.env.RQ4_UPSTREAM || "redis";
const UPSTREAM_PORT = Number(process.env.RQ4_UPSTREAM_PORT || 6379);

const INCR_MARKER = "incr\r\n"; // ioredis sends lowercase command names

let mode = readMode();
let server = null;
const conns = new Set();

function readMode() {
  try {
    return fs.readFileSync(CONTROL, "utf8").trim() || "pass";
  } catch {
    return "pass";
  }
}

function log(...args) {
  console.log(new Date().toISOString(), ...args);
}

function applyMode(next) {
  if (next === mode) return;
  log(`mode: ${mode} -> ${next}`);
  mode = next;

  if (next === "refuse") {
    if (server) {
      server.close();
      server = null;
    }
    for (const c of conns) {
      c.client.destroy();
      if (c.upstream) c.upstream.destroy();
    }
    conns.clear();
    log("refuse: listener closed, live sockets destroyed");
    return;
  }

  if (!server) startServer();

  if (next === "pass") {
    for (const c of conns) {
      if (c.pending && c.pending.length) {
        const pending = c.pending;
        c.pending = Buffer.alloc(0);
        writeUpstream(c, pending);
        log(`resume: flushed ${pending.length} buffered bytes on a stalled connection`);
      }
    }
  }
}

function startServer() {
  server = net.createServer(handleClient);
  server.on("error", (err) => log("server error:", err.message));
  server.listen(PORT, () => log(`listening on :${PORT} -> ${UPSTREAM_HOST}:${UPSTREAM_PORT}`));
}

function writeUpstream(c, buf) {
  if (!c.upstream) {
    c.upstream = net.connect(UPSTREAM_PORT, UPSTREAM_HOST);
    c.upstream.on("data", (d) => {
      if (c.awaitingReply) {
        // midwindow: Redis executed the INCR and replied. The reply dies here.
        c.awaitingReply = false;
        c.dropped = true;
        log("midwindow: INCR executed upstream, reply dropped, client socket destroyed");
        c.client.destroy();
        c.upstream.destroy();
        return;
      }
      if (mode === "stall") return; // upstream data while stalled: swallow
      c.client.write(d);
    });
    c.upstream.on("close", () => {
      if (!c.client.destroyed) c.client.destroy();
    });
    c.upstream.on("error", () => c.client.destroy());
  }
  c.upstream.write(buf);
}

function handleClient(client) {
  const c = {
    client,
    upstream: null,
    pending: Buffer.alloc(0),
    watch: Buffer.alloc(0),
    awaitingReply: false,
    dropped: false,
  };
  conns.add(c);

  client.on("close", () => {
    conns.delete(c);
    if (c.upstream && !c.upstream.destroyed) c.upstream.destroy();
  });
  client.on("error", () => client.destroy());

  if (mode === "stall") {
    // New connection while stalled: swallow everything, connect upstream only
    // on resume (bytes are buffered in `pending` below).
    client.on("data", (d) => {
      c.pending = Buffer.concat([c.pending, d]);
    });
    return;
  }

  client.on("data", (d) => {
    if (c.dropped) return;

    if (mode === "midwindow") {
      log("midwindow chunk:", JSON.stringify(d.toString().slice(0, 160)));
    }

    if (mode === "refuse") {
      client.destroy();
      return;
    }

    if (mode === "stall") {
      c.pending = Buffer.concat([c.pending, d]);
      return;
    }

    if (mode === "midwindow" && !c.awaitingReply) {
      // Case-insensitive: ioredis writes `incr`, hand-written RESP may use
      // `INCR`. RESP is ASCII, so lowercasing for detection is safe.
      const idx = d.toString().toLowerCase().indexOf(INCR_MARKER);
      if (idx !== -1) {
        // Forward everything up to and including the full INCR command. The
        // command's argument line follows the marker inside the same write
        // (ioredis writes one RESP command per write), so forwarding the whole
        // chunk is the complete command.
        writeUpstream(c, d);
        c.awaitingReply = true;
        return;
      }
      writeUpstream(c, d);
      return;
    }

    writeUpstream(c, d);
  });
}

startServer();
// Deliberately NOT unref'd: in `refuse` mode the listener is closed, and the
// timer must keep the proxy alive so it can come back to `pass`.
setInterval(() => {
  const next = readMode();
  if (next !== mode) applyMode(next);
}, 100);

log("rq4 fault proxy starting, mode:", mode);
