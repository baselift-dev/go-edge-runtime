const cat = require("cat");
const dog = require("dog");

module.exports = require("http").createServer((_, response) => {
  response.writeHead(200, {"content-type": "application/json"});
  response.end(JSON.stringify({cat: cat.say, dog: dog.say}));
});
