#ifndef GO_EDGE_ONNX_BRIDGE_H
#define GO_EDGE_ONNX_BRIDGE_H
#include "onnxruntime_c_api.h"
#include <stdlib.h>
#include <stdint.h>
typedef struct EdgeSession EdgeSession;
int edge_release_allocator_memory(void);
char *edge_ort_init(const char *path);
char *edge_ort_session(const void *model, size_t length, EdgeSession **out);
size_t edge_ort_count(EdgeSession *session, int output);
const char *edge_ort_name(EdgeSession *session, int output, size_t i);
void edge_ort_close(EdgeSession *session);
char *edge_ort_tensor(void *data, size_t bytes, const int64_t *shape, size_t rank, int type, OrtValue **out);
char *edge_ort_strings(const char **data, const int64_t *shape, size_t rank, size_t count, OrtValue **out);
void edge_ort_release(OrtValue *value);
char *edge_ort_run_options(OrtRunOptions **out);
void edge_ort_cancel(OrtRunOptions *options);
void edge_ort_release_options(OrtRunOptions *options);
char *edge_ort_run(EdgeSession *session, OrtRunOptions *options, const char **names, OrtValue **values, size_t count, OrtValue **outputs);
char *edge_ort_output(OrtValue *value, int *type, int64_t **shape, size_t *rank, void **data, size_t *bytes);
#endif
