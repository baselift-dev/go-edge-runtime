package engine

import _ "embed"

//go:embed bootstrap.js
var Bootstrap []byte

//go:embed runtime-init.js
var RuntimeInit []byte

//go:embed runtime-entry.js
var RuntimeEntry []byte

//go:embed background.js
var Background []byte

//go:embed worker-options.js
var WorkerOptions []byte

//go:embed ai.js
var AI []byte

//go:embed filesystem.js
var FileSystem []byte

//go:embed package-filesystem.js
var PackageFileSystem []byte

//go:embed file-fetch.js
var FileFetch []byte

//go:embed node-fs-promises.js
var NodeFSPromises []byte

// Dynamic Node network imports are mapped to these adapters for user workers.
// Bootstrap imports remain scoped to the original Deno builtins.
//
//go:embed node-loopback.js
var NodeLoopback []byte

//go:embed node-net.js
var NodeNet []byte

//go:embed node-http.js
var NodeHTTP []byte

//go:embed node-https.js
var NodeHTTPS []byte

//go:embed node-tls.js
var NodeTLS []byte

//go:embed node-http2.js
var NodeHTTP2 []byte

//go:embed permissions.js
var Permissions []byte

//go:embed node-fs.js
var NodeFS []byte

//go:embed onnx.js
var ONNX []byte

//go:embed s3-worker.js
var S3Worker []byte

//go:embed s3-transport.js
var S3Transport []byte

//go:embed s3-filesystem.js
var S3FileSystem []byte

//go:embed telemetry.ts
var Telemetry []byte

//go:embed telemetry-ops.js
var TelemetryOps []byte

//go:embed telemetry-primordials.js
var TelemetryPrimordials []byte

//go:embed telemetry-http.js
var TelemetryHTTP []byte

//go:embed framed-transport.js
var FramedTransport []byte

//go:embed legacy-network.js
var LegacyNetwork []byte
