const http = require("http");
const { message } = require("./message.mjs");

http.createServer((_request, response) => {
  response.writeHead(200, { "content-type": "text/plain" });
  response.end(message);
}).listen(8080);
