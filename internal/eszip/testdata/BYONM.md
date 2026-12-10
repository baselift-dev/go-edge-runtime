# Native BYONM fixtures

These synthetic archives were produced by the pinned native v1.76.2 Docker
image, digest edd22bef4477b900d5c300e287ce9b18bff9b81a0291bee14ee0b7c7b71a2899.
Networking was disabled and all packages were supplied locally. The original
console-only native-byonm.eszip provenance is in native-byonm.md.

- native-byonm-mapped.eszip: /app/functions/mapped/index.ts, scoped import map,
  local-pkg 1.0.0, root and scope response values. See reports/byonm-mapped-inspect.log.
- native-byonm-symlink.eszip: /app/functions/symlink/index.ts, linked -> actual.
- native-byonm-long-link.eszip: /input/long/index.ts, linked-package -> actual-package.
  See reports/byonm-long-link-build-first.json and the failing native rkyv oracle
  at reports/byonm-long-link-validation-first.log.

The long fixture tests the non-inline name representation. No source or package
was downloaded from a registry. Native structs and rkyv 0.7.44 were used only in
an isolated metadata diagnostic, never as the Go runtime backend.

- native-byonm-mapped.eszip: SHA-256 `512a71f238b45cde3b9b8db4c1fcc19850a7bfa0486c064627ec3837bf033184`
- native-byonm-symlink.eszip: SHA-256 `5b407f45084bfabca667e2dd797d8b5dc36b22937a88ae5fe481d8966cbd603c`
- native-byonm-long-link.eszip: SHA-256 `2dbc2b58f447534111460d3d5d6c0627b902c7e0df09ad998e0fd177e1097c05`
