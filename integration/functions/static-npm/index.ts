import ms from "npm:ms@2.1.3";
Deno.serve(async () => Response.json({duration:ms("2h"),asset:await Deno.readTextFile("asset.txt")}));
