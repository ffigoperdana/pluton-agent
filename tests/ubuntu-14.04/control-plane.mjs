// Synthetic Pluton server for the disposable Ubuntu 14.04 virtual machine: verified
// TLS, one-time enrollment, signed requests, and one leased command at a time.
// Never a live server. Usage: node control-plane.mjs <private directory> [port]
//   token         one-time enrollment token; removed when it is used
//   command.json  {id, type, payload}; leased to the next poll and removed
//   proof.jsonl   one line per enrollment, heartbeat, acknowledgement and completion
import crypto from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import path from "node:path";

const [directory, port = "18443"] = process.argv.slice(2);
const file = (name) => path.join(directory, name);
const record = (event) =>
  fs.appendFileSync(
    file("proof.jsonl"),
    JSON.stringify({ time: new Date().toISOString(), ...event }) + "\n",
  );
const hmac = (key, text) =>
  crypto.createHmac("sha256", key).update(text).digest("base64");
const nonces = new Set();
const lease = () => new Date(Date.now() + 60_000).toISOString();

function verify(request, raw) {
  const agent = JSON.parse(fs.readFileSync(file("agent.json"), "utf8"));
  const header = (name) => request.headers[`x-pluton-agent-${name}`] ?? "";
  const text = [
    header("timestamp"),
    header("nonce"),
    "POST",
    request.url,
    crypto.createHash("sha256").update(raw).digest("base64url"),
  ].join("\n");
  if (
    header("id") !== agent.agentId ||
    Math.abs(Date.now() - Number(header("timestamp"))) > 60_000 ||
    nonces.has(header("nonce")) ||
    header("signature") !== hmac(agent.secret, text)
  )
    throw new Error("bad signature");
  nonces.add(header("nonce"));
  return agent;
}

function leaseCommand(secret) {
  if (!fs.existsSync(file("command.json"))) return null;
  const { id, type, payload } = JSON.parse(
    fs.readFileSync(file("command.json"), "utf8"),
  );
  fs.unlinkSync(file("command.json"));
  const command = {
    id,
    type,
    idempotencyKey: `test:${id}`,
    leaseToken: crypto.randomBytes(24).toString("hex"),
    leaseExpiresAt: lease(),
    signatureTimestamp: String(Date.now()),
    payload,
  };
  command.signature = hmac(
    secret,
    [
      "command",
      command.signatureTimestamp,
      id,
      type,
      JSON.stringify(payload),
      command.idempotencyKey,
      command.leaseToken,
      Date.parse(command.leaseExpiresAt),
    ].join("\n"),
  );
  return command;
}

function answer(request, raw) {
  const body = JSON.parse(raw);
  if (request.url === "/api/agent/enroll") {
    if (body.token !== fs.readFileSync(file("token"), "utf8").trim())
      throw new Error("bad token");
    fs.unlinkSync(file("token"));
    const agent = {
      agentId: `agent-${crypto.randomBytes(4).toString("hex")}`,
      secret: crypto.randomBytes(32).toString("hex"),
    };
    fs.writeFileSync(file("agent.json"), JSON.stringify(agent), { mode: 0o600 });
    record({ event: "enroll", inventory: body.inventory });
    return { deviceId: "synthetic-device", ...agent, pollIntervalSeconds: 5 };
  }
  const agent = verify(request, raw);
  if (request.url === "/api/agent/heartbeat") {
    record({ event: "heartbeat", version: body.agentVersion });
    return {};
  }
  if (request.url === "/api/agent/poll")
    return { command: leaseCommand(agent.secret) };
  const [, id, action] =
    /^\/api\/agent\/commands\/([^/]+)\/(ack|events|status|complete)$/.exec(
      request.url,
    );
  if (action === "status") return { cancelled: false, leaseExpiresAt: lease() };
  delete body.leaseToken;
  if (action !== "events") record({ event: action, id, ...body });
  return {};
}

https
  .createServer(
    {
      cert: fs.readFileSync(file("cert.pem")),
      key: fs.readFileSync(file("key.pem")),
    },
    async (request, response) => {
      let raw = "";
      for await (const chunk of request) raw += chunk;
      let status = 200,
        text;
      try {
        text = { success: true, result: answer(request, raw) };
      } catch (error) {
        record({ event: "rejected", url: request.url, reason: error.message });
        status = 401;
        text = { success: false, error: "Synthetic request rejected" };
      }
      response.writeHead(status, { "content-type": "application/json" });
      response.end(JSON.stringify(text));
    },
  )
  .listen(Number(port), "127.0.0.1", () => console.log("ready"));
