const http = require("http");

const server = http.createServer((_, response) => {
  response.writeHead(200, {"content-type": "text/plain"});
  response.end("commonjs-custom-main");
});

server.listen(8080);
