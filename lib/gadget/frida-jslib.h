/*
 * Interface between the Gadget and a "jslib": a native library that exposes functions, and optionally a JavaScript
 * prelude, to every script the Gadget runs.
 *
 * A jslib exports a single function, frida_jslib_init(). The Gadget calls it once, before the first script is created,
 * and passes a table of host functions. The jslib must not link against Gum: the table is the only way to reach the
 * Gadget's own copy of it.
 *
 * This header has no dependencies, so that jslib authors do not need GLib or Gum headers.
 */

#ifndef __FRIDA_JSLIB_H__
#define __FRIDA_JSLIB_H__

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FRIDA_JSLIB_ABI_VERSION 1

#ifdef _WIN32
# define FRIDA_JSLIB_EXPORT __declspec (dllexport)
#else
# define FRIDA_JSLIB_EXPORT __attribute__ ((visibility ("default")))
#endif

typedef struct _FridaJslibApi FridaJslibApi;
typedef struct _FridaJslibValue FridaJslibValue;
typedef struct _FridaJslibHost FridaJslibHost;

typedef enum {
  FRIDA_JSLIB_VOID,
  FRIDA_JSLIB_BOOLEAN,
  FRIDA_JSLIB_INT,
  FRIDA_JSLIB_UINT,
  FRIDA_JSLIB_INT64,
  FRIDA_JSLIB_UINT64,
  FRIDA_JSLIB_NUMBER,
  FRIDA_JSLIB_STRING,
  FRIDA_JSLIB_POINTER,
} FridaJslibType;

struct _FridaJslibValue
{
  unsigned int type;

  union
  {
    int b;
    int i;
    unsigned int u;
    int64_t i64;
    uint64_t u64;
    double n;
    const char * s;
    void * p;
  };
};

/*
 * Returns non-zero on success. To raise a JavaScript exception, call host->set_error() and return zero.
 *
 * A returned string must stay valid until the function is called again, because the Gadget copies it afterwards.
 */
typedef int (* FridaJslibFunc) (const FridaJslibValue * args, FridaJslibValue * retval, void * user_data,
    void ** error);

struct _FridaJslibHost
{
  /* sizeof (FridaJslibHost) as the Gadget knows it. Check it before reading any field added after version 1. */
  unsigned int size;
  unsigned int abi_version;

  FridaJslibApi * (* api_new) (const char * name);

  /*
   * arg_types has one character per argument: t boolean, i int, u uint, q int64, Q uint64, n number, s string,
   * p pointer
   */
  void (* api_add_function) (FridaJslibApi * api, const char * name, const char * arg_types, FridaJslibType retval_type,
      FridaJslibFunc func, void * user_data);

  void (* api_set_prelude) (FridaJslibApi * api, const char * source);

  /* Makes the namespace visible to scripts, and takes over the caller's reference to it. */
  void (* api_publish) (FridaJslibApi * api);

  void (* set_error) (void ** error, const char * message);
};

typedef void (* FridaJslibInitFunc) (const FridaJslibHost * host);

#ifdef __cplusplus
}
#endif

#endif
