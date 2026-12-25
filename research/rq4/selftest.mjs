#!/usr/bin/env node
/**
 * RQ4 injection self-test — verifies the fault proxy actually produces the
 * four behaviours before any measurement is taken. Raw RESP over TCP, no
 * client library: what is asserted is exactly what the API's client sees.
 *
 * Run on the compose network with the control directory mounted:
 *   docker run --rm --network cybervault_cybervault-network \
 *     -v <repo>/research/rq4:/rq4:ro -v <control>:/control \
 *     -e RQ4_CONTROL=/control/mode -e REDIS_PASSWORD=... \
 *     node:24-alpine node /rq4/selftest.mjs
 */
import net from "node:net";
import fs from "node:fs";

const CONTROL = process.env.RQ4_CONTROL || "/control/mode";
const PROXY_HOST = process.env.RQ4_PROXY_HOST || "rq4-proxy";
const PROXY_PORT = Number(process.env.RQ4_PORT || 6399);
const REDIS_HOST = process.env.RQ4_REDIS_HOST || "redis";
const REDIS_PORT = 6379;
const PASSWORD = process.env.REDIS_PASSWORD || "cybervault_redis_secret";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const setMode = (m) => fs.writeFileSync(CONTROL, m);

const authCmd = `*2\r\n$4\r\nAUTH\r\n$${PASSWORD.length}\r\n${PASSWORD}\r\n`;
const incrCmd = (key) => `*2\r\n$4\r\nINCR\r\n$${key.length}\r\n${key}\r\n`;
const getCmd = (key) => `*2\r\n$3\r\nGET\r\n$${key.length}\r\n${key}\r\n`;

function openSocket(host, port) {
  const state = { sock: null, buf: Buffer.alloc(0), closed: false, error: null, connected: false };
  const waiters = [];
  const sock = net.connect(port, host);
  state.sock = sock;
  sock.on("connect", () => {
    state.connected = true;
  });
  sock.on("data", (d) => {
    state.buf = Buffer.concat([state.buf, d]);
    waiters.splice(0).forEach((w) => w());
  });
  sock.on("close", () => {
    state.closed = true;
    waiters.splice(0).forEach((w) => w());
  });
  sock.on("error", (e) => {
    state.error = e.code || e.message;
    waiters.splice(0).forEach((w) => w());
  });
  state.write = (s) => sock.write(s);
  state.waitFor = (pred, timeoutMs) =>
    new Promise((resolve) => {
      const check = () => {
        if (pred(state)) {
          clearTimeout(t);
          resolve(true);
          return true;
        }
        return false;
      };
      const t = setTimeout(() => {
        const i = waiters.indexOf(notify);
        if (i >= 0) waiters.splice(i, 1);
        resolve(check());
      }, timeoutMs);
      const notify = () => {
        if (check()) return;
        waiters.push(notify);
      };
      if (!check()) waiters.push(notify);
    });
  state.destroy = () => sock.destroy();
  return state;
}

let failures = 0;
function check(name, ok, detail) {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? ` — ${detail}` : ""}`);
  if (!ok) failures += 1;
}

async function main() {
  // Leftover keys from a previous run would turn ":1" into ":2" and fail the
  // pass assertion — clear them from a direct connection first.
  {
    const direct = openSocket(REDIS_HOST, REDIS_PORT);
    direct.write(authCmd);
    await direct.waitFor((x) => x.buf.includes("+OK"), 3000);
    for (const key of ["rq4:self:pass", "rq4:self:stall", "rq4:self:mid"]) {
      direct.write(`*2\r\n$3\r\nDEL\r\n$${key.length}\r\n${key}\r\n`);
      await direct.waitFor((x) => x.buf.includes(":1") || x.buf.includes(":0"), 2000);
      direct.buf = Buffer.alloc(0);
    }
    direct.destroy();
  }

  // --- pass: AUTH answered, INCR answered with an integer -------------------
  setMode("pass");
  await sleep(300);
  {
    const s = openSocket(PROXY_HOST, PROXY_PORT);
    s.write(authCmd);
    const authed = await s.waitFor((x) => x.buf.includes("+OK"), 3000);
    check("pass: AUTH reply flows", authed, `closed=${s.closed} err=${s.error}`);
    s.write(incrCmd("rq4:self:pass"));
    const replied = await s.waitFor((x) => x.buf.includes(":1"), 3000);
    check("pass: INCR reply flows (:1)", replied, `buf=${JSON.stringify(s.buf.toString())}`);
    s.destroy();
  }

  // --- refuse: connection refused ------------------------------------------
  setMode("refuse");
  await sleep(300);
  {
    const s = openSocket(PROXY_HOST, PROXY_PORT);
    const errored = await s.waitFor((x) => x.error !== null, 3000);
    check("refuse: ECONNREFUSED", errored && s.error === "ECONNREFUSED", `error=${s.error}`);
    s.destroy();
  }

  // --- stall: connected, bytes accepted, no reply, no close, no error -------
  setMode("stall");
  await sleep(300);
  {
    const s = openSocket(PROXY_HOST, PROXY_PORT);
    const connected = await s.waitFor((x) => x.connected, 3000);
    s.write(authCmd);
    s.write(incrCmd("rq4:self:stall"));
    await sleep(1200);
    check(
      "stall: silence (no reply, no close, no error)",
      connected && !s.closed && s.error === null && s.buf.length === 0,
      `connected=${connected} closed=${s.closed} err=${s.error} bytes=${s.buf.length}`,
    );
    s.destroy();
  }

  // --- midwindow: INCR forwarded (counter lands), reply dropped -------------
  setMode("midwindow");
  await sleep(300);
  {
    const s = openSocket(PROXY_HOST, PROXY_PORT);
    s.write(authCmd);
    const authed = await s.waitFor((x) => x.buf.includes("+OK"), 3000);
    check("midwindow: AUTH still piped", authed, `closed=${s.closed} err=${s.error}`);
    s.buf = Buffer.alloc(0); // drop the AUTH reply so the INCR assertion is exact
    s.write(incrCmd("rq4:self:mid"));
    const closedNoReply = await s.waitFor((x) => x.closed || x.error !== null, 3000);
    check(
      "midwindow: connection dropped without the INCR reply",
      closedNoReply && s.buf.length === 0,
      `closed=${s.closed} err=${s.error} bytes=${s.buf.length}`,
    );
    s.destroy();

    // The counter must have landed in Redis — that is the whole point.
    const direct = openSocket(REDIS_HOST, REDIS_PORT);
    direct.write(authCmd);
    await direct.waitFor((x) => x.buf.includes("+OK"), 3000);
    direct.write(getCmd("rq4:self:mid"));
    const got = await direct.waitFor((x) => x.buf.includes("$"), 3000);
    const landed = got && !direct.buf.includes("$-1");
    check("midwindow: counter landed in Redis despite the lost reply", landed, `buf=${JSON.stringify(direct.buf.toString())}`);
    direct.destroy();
  }

  // --- cleanup --------------------------------------------------------------
  setMode("pass");
  await sleep(300);
  {
    const direct = openSocket(REDIS_HOST, REDIS_PORT);
    direct.write(authCmd);
    await direct.waitFor((x) => x.buf.includes("+OK"), 3000);
    for (const key of ["rq4:self:pass", "rq4:self:stall", "rq4:self:mid"]) {
      direct.write(`*2\r\n$3\r\nDEL\r\n$${key.length}\r\n${key}\r\n`);
      await direct.waitFor((x) => x.buf.includes(":1") || x.buf.includes(":0"), 2000);
      direct.buf = Buffer.alloc(0);
    }
    direct.destroy();
    console.log("cleanup: self-test keys deleted, mode=pass");
  }

  console.log(failures === 0 ? "SELFTEST OK" : `SELFTEST FAILED (${failures})`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error("selftest crashed:", err);
  process.exit(1);
});
