"use strict";

const http = require("node:http");
const { readFile } = require("node:fs/promises");
const { join } = require("node:path");

const assets = new Map([
  ["/", ["index.html", "text/html"]],
  ["/index.html", ["index.html", "text/html"]],
  ["/style.css", ["style.css", "text/css"]],
  ["/app.js", ["app.js", "text/javascript"]]
]);
const host = "127.0.0.1";
const port = 18765;

http.createServer(async (request, response) => {
  const asset = assets.get(request.url.split("?")[0]);
  if (!asset || !["GET", "HEAD"].includes(request.method)) {
    response.writeHead(404).end();
    return;
  }
  try {
    const [file, type] = asset;
    const body = await readFile(join(__dirname, "dist", file));
    response.writeHead(200, {
      "Content-Type": type + "; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    }).end(request.method === "HEAD" ? undefined : body);
  } catch {
    response.writeHead(500).end();
  }
}).listen(port, host, () => process.stdout.write("Local preview: http://" + host + ":" + port + "/\n"));
