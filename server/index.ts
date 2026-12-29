import { createServer } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { parseLogText } from "../src/analyser.ts";

const PORT = 3001;
const MAX_BODY = 12 * 1024 * 1024;

const db = new DatabaseSync(fileURLToPath(new URL("./scans.db", import.meta.url)));
db.exec(`CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  filename TEXT NOT NULL,
  createdAt TEXT NOT NULL,
  total INTEGER NOT NULL,
  failed INTEGER NOT NULL,
  suspiciousIps INTEGER NOT NULL
)`);

const insertScan = db.prepare(
  "INSERT INTO scans (filename, createdAt, total, failed, suspiciousIps) VALUES (?, ?, ?, ?, ?)",
);
const listScans = db.prepare("SELECT * FROM scans ORDER BY id DESC LIMIT 20");

function send(res: ServerResponse, status: number, data: unknown) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(data));
}

async function readBody(req: IncomingMessage) {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) throw new Error("too large");
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

const clamp = (value: unknown, min: number, max: number, fallback: number) =>
  Math.max(min, Math.min(max, Number(value) || fallback));

createServer(async (req, res) => {
  try {
    if (req.method === "GET" && req.url === "/api/scans") {
      return send(res, 200, listScans.all());
    }

    if (req.method === "POST" && req.url === "/api/analyse") {
      if (!req.headers["content-type"]?.startsWith("application/json")) {
        return send(res, 415, { error: "Send JSON" });
      }
      const body = await readBody(req);
      if (typeof body?.text !== "string") {
        return send(res, 400, { error: "Missing log text" });
      }
      const result = parseLogText(
        body.text,
        clamp(body.threshold, 2, 50, 5),
        clamp(body.windowSeconds, 10, 3600, 60),
      );
      if (result.total > 0) {
        insertScan.run(
          String(body.filename ?? "unknown").slice(0, 200),
          new Date().toISOString(),
          result.total,
          result.failed,
          result.suspiciousIps,
        );
      }
      return send(res, 200, result);
    }

    send(res, 404, { error: "Not found" });
  } catch {
    send(res, 400, { error: "Bad request" });
  }
}).listen(PORT, "127.0.0.1", () => {
  console.log(`Backend running on http://127.0.0.1:${PORT}`);
});
