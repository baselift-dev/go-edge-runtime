//go:build cgo

#include "bridge.h"
#include <dlfcn.h>
#include <string.h>
#if defined(__GLIBC__)
#include <malloc.h>
#endif
int edge_release_allocator_memory(void) {
#if defined(__GLIBC__)
  return malloc_trim(0);
#else
  return 0;
#endif
}

static const OrtApi *api;
static OrtEnv *env;
static OrtAllocator *allocator;
static OrtMemoryInfo *memory;
struct EdgeSession { OrtSession *value; size_t inputs, outputs; char **input_names, **output_names; };
static char *error(OrtStatus *status) {
  if (!status) return NULL;
  char *message = strdup(api->GetErrorMessage(status));
  api->ReleaseStatus(status);
  return message;
}
#define CHECK(expr) do { char *e = error(expr); if (e) return e; } while (0)
char *edge_ort_init(const char *path) {
  void *library=dlopen(path,RTLD_NOW|RTLD_LOCAL);
  if(!library) return strdup(dlerror());
  const OrtApiBase *(*base)(void)=dlsym(library,"OrtGetApiBase");
  if(!base) return strdup("ONNX Runtime has no OrtGetApiBase symbol");
  api=base()->GetApi(ORT_API_VERSION);
  if(!api) return strdup("ONNX Runtime does not support API version 20");
  CHECK(api->CreateEnv(ORT_LOGGING_LEVEL_WARNING,"GO_EDGE_ONNX",&env));
  CHECK(api->GetAllocatorWithDefaultOptions(&allocator));
  CHECK(api->CreateCpuMemoryInfo(OrtArenaAllocator,OrtMemTypeDefault,&memory));
  return NULL;
}
char *edge_ort_session(const void *model, size_t length, EdgeSession **out) {
  OrtSessionOptions *options=NULL; OrtStatus *status=NULL;
  CHECK(api->CreateSessionOptions(&options));
  // Match native session.rs: one intra-op thread, all graph optimization,
  // no CPU arena or shape-dependent memory pattern cache.
  if(!(status=api->SetIntraOpNumThreads(options,1)) &&
     !(status=api->SetSessionGraphOptimizationLevel(options,ORT_ENABLE_ALL)) &&
     !(status=api->DisableCpuMemArena(options)) &&
     !(status=api->DisableMemPattern(options))) {
    EdgeSession *s=calloc(1,sizeof(*s));
    if(!s) { api->ReleaseSessionOptions(options); return strdup("allocation failed"); }
    status=api->CreateSessionFromArray(env,model,length,options,&s->value);
    if(!status) status=api->SessionGetInputCount(s->value,&s->inputs);
    if(!status) status=api->SessionGetOutputCount(s->value,&s->outputs);
    if(!status) {
      s->input_names=calloc(s->inputs,sizeof(char*)); s->output_names=calloc(s->outputs,sizeof(char*));
      if((s->inputs&&!s->input_names)||(s->outputs&&!s->output_names)) {edge_ort_close(s);api->ReleaseSessionOptions(options);return strdup("allocation failed");}
      for(size_t i=0;i<s->inputs&&!status;i++) status=api->SessionGetInputName(s->value,i,allocator,&s->input_names[i]);
      for(size_t i=0;i<s->outputs&&!status;i++) status=api->SessionGetOutputName(s->value,i,allocator,&s->output_names[i]);
    }
    if(status) edge_ort_close(s); else *out=s;
  }
  api->ReleaseSessionOptions(options);
  return error(status);
}
size_t edge_ort_count(EdgeSession *s,int output) { return output?s->outputs:s->inputs; }
const char *edge_ort_name(EdgeSession *s,int output,size_t i) { return output?s->output_names[i]:s->input_names[i]; }
void edge_ort_close(EdgeSession *s) {
  if(!s) return;
  if(s->value) api->ReleaseSession(s->value);
  if(s->input_names) {for(size_t i=0;i<s->inputs;i++) if(s->input_names[i]) allocator->Free(allocator,s->input_names[i]);free(s->input_names);}
  if(s->output_names) {for(size_t i=0;i<s->outputs;i++) if(s->output_names[i]) allocator->Free(allocator,s->output_names[i]);free(s->output_names);}
  free(s);
}
char *edge_ort_tensor(void *data,size_t bytes,const int64_t *shape,size_t rank,int type,OrtValue **out) {
  return error(api->CreateTensorWithDataAsOrtValue(memory,data,bytes,shape,rank,(ONNXTensorElementDataType)type,out));
}
char *edge_ort_strings(const char **data,const int64_t *shape,size_t rank,size_t count,OrtValue **out) {
  CHECK(api->CreateTensorAsOrtValue(allocator,shape,rank,ONNX_TENSOR_ELEMENT_DATA_TYPE_STRING,out));
  char *e=error(api->FillStringTensor(*out,data,count));
  if(e) {api->ReleaseValue(*out);*out=NULL;}
  return e;
}
void edge_ort_release(OrtValue *value) { if(value) api->ReleaseValue(value); }
char *edge_ort_run_options(OrtRunOptions **out) {return error(api->CreateRunOptions(out));}
void edge_ort_cancel(OrtRunOptions *options) {OrtStatus *s=api->RunOptionsSetTerminate(options);if(s)api->ReleaseStatus(s);}
void edge_ort_release_options(OrtRunOptions *options) {api->ReleaseRunOptions(options);}
char *edge_ort_run(EdgeSession *s,OrtRunOptions *options,const char **names,OrtValue **values,size_t count,OrtValue **outputs) {
  return error(api->Run(s->value,options,names,(const OrtValue* const*)values,count,(const char* const*)s->output_names,s->outputs,outputs));
}
char *edge_ort_output(OrtValue *value,int *type,int64_t **shape,size_t *rank,void **data,size_t *bytes) {
  OrtTensorTypeAndShapeInfo *info=NULL;size_t elements;ONNXTensorElementDataType t;
  CHECK(api->GetTensorTypeAndShape(value,&info));
  OrtStatus *status=api->GetTensorElementType(info,&t);
  if(!status) status=api->GetDimensionsCount(info,rank);
  if(!status) status=api->GetTensorShapeElementCount(info,&elements);
  if(!status) { *shape=calloc(*rank?*rank:1,sizeof(int64_t)); if(!*shape) {api->ReleaseTensorTypeAndShapeInfo(info);return strdup("allocation failed");} status=api->GetDimensions(info,*shape,*rank); }
  api->ReleaseTensorTypeAndShapeInfo(info);
  if(status) {free(*shape);*shape=NULL;return error(status);}
  size_t width;
  switch(t) {
    case ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT:case ONNX_TENSOR_ELEMENT_DATA_TYPE_INT32:case ONNX_TENSOR_ELEMENT_DATA_TYPE_UINT32:width=4;break;
    case ONNX_TENSOR_ELEMENT_DATA_TYPE_DOUBLE:case ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64:case ONNX_TENSOR_ELEMENT_DATA_TYPE_UINT64:width=8;break;
    case ONNX_TENSOR_ELEMENT_DATA_TYPE_INT16:case ONNX_TENSOR_ELEMENT_DATA_TYPE_UINT16:width=2;break;
    case ONNX_TENSOR_ELEMENT_DATA_TYPE_INT8:case ONNX_TENSOR_ELEMENT_DATA_TYPE_UINT8:case ONNX_TENSOR_ELEMENT_DATA_TYPE_BOOL:width=1;break;
    default:free(*shape);*shape=NULL;return strdup("ONNX output tensor type is not supported by the native JS tensor interface");
  }
  if(elements>SIZE_MAX/width) {free(*shape);*shape=NULL;return strdup("tensor size overflow");}
  *type=t;*bytes=elements*width;
  char *e=error(api->GetTensorMutableData(value,data));
  if(e) {free(*shape);*shape=NULL;} return e;
}
