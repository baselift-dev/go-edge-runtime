const http = require("http");

http.createServer((_request, response) => {
  response.end("commonjs-simple");
}).listen(8080);
