import http from "node:http";
http.createServer((req, res) => {
  res.setHeader("Content-Type", "application/json");
  let body = "";
  req.on("data", (chunk) => { body += chunk; });
  req.on("end", () => res.end(JSON.stringify({ method: req.method, url: req.url, body })));
}).listen(8080);
