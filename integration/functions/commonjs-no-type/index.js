const http = require("http");

const server = http.createServer((_, response) => {
  response.writeHead(200, {"content-type": "text/plain"});
  response.end("commonjs-no-type");
});

server.listen(8080);
