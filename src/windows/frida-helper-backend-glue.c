#include "frida-helper-backend.h"

#include "frida-pipe.h"

#include <gio/gio.h>
#include <gum/arch-arm64/gumarm64writer.h>
#include <gum/arch-x86/gumx86writer.h>
#include <gum/gum.h>
#include <gum/gumwindows.h>

#include <windows.h>
#include <tlhelp32.h>
#include <strsafe.h>
#include <winternl.h>

#define CHECK_OS_RESULT(n1, cmp, n2, op) \
  if (!((n1) cmp (n2))) \
  { \
    failed_operation = op; \
    goto os_failure; \
  }

#define CHECK_NT_RESULT(n1, cmp, n2, op) \
  if (!((n1) cmp (n2))) \
  { \
    failed_operation = op; \
    goto nt_failure; \
  }

typedef struct _FridaInjectInstance FridaInjectInstance;
typedef struct _FridaInjectionDetails FridaInjectionDetails;
typedef struct _FridaRemoteWorkerContext FridaRemoteWorkerContext;

struct _FridaInjectInstance
{
  HANDLE process_handle;
  gpointer free_address;
  GPtrArray * mappers;
  gpointer stay_resident_address;
};

#ifdef HAVE_MAPPER

#define FRIDA_MAX_MAPPED_LIBRARIES 3

typedef struct _FridaMapperWorkerContext FridaMapperWorkerContext;

struct _FridaMapperWorkerContext
{
  gboolean stay_resident;

  gchar entrypoint_data[MAX_PATH + 1];

  guint num_libraries;
  gpointer constructors[FRIDA_MAX_MAPPED_LIBRARIES];
  gpointer entrypoint;
  gpointer destructors[FRIDA_MAX_MAPPED_LIBRARIES];

  FridaWindowsInjectorState injector_state;
};

#endif

struct _FridaInjectionDetails
{
  HANDLE process_handle;
  const WCHAR * dll_path;
  const gchar * entrypoint_name;
  const gchar * entrypoint_data;
};

struct _FridaRemoteWorkerContext
{
  gboolean stay_resident;

  gpointer load_library_impl;
  gpointer get_proc_address_impl;
  gpointer free_library_impl;
  gpointer virtual_free_impl;
  gpointer get_last_error_impl;

  WCHAR dll_path[MAX_PATH + 1];
  gchar entrypoint_name[256];
  gchar entrypoint_data[MAX_PATH + 1];

  FridaWindowsInjectorState injector_state;

  gpointer entrypoint;
  gpointer argument;
};

typedef struct _FridaProcessBasicInformation FridaProcessBasicInformation;

struct _FridaProcessBasicInformation
{
  NTSTATUS exit_status;
  PVOID peb_base_address;
  ULONG_PTR affinity_mask;
  LONG base_priority;
  ULONG_PTR unique_process_id;
  ULONG_PTR inherited_from_unique_process_id;
};

typedef struct _RtlClientId RtlClientId;

struct _RtlClientId
{
  SIZE_T unique_process;
  SIZE_T unique_thread;
};

typedef NTSTATUS (WINAPI * RtlCreateUserThreadFunc) (HANDLE process, SECURITY_DESCRIPTOR * sec,
    BOOLEAN create_suspended, ULONG stack_zero_bits, SIZE_T * stack_reserved, SIZE_T * stack_commit,
    LPTHREAD_START_ROUTINE start_address, LPVOID parameter, HANDLE * thread_handle, RtlClientId * result);

static void frida_propagate_open_process_error (guint32 pid, DWORD os_error, GError ** error);
static gboolean frida_enable_debug_privilege (void);
static gboolean frida_process_is_exiting (HANDLE process);

static gboolean frida_remote_worker_context_init (FridaRemoteWorkerContext * rwc, FridaInjectionDetails * details, GError ** error);
static gsize frida_remote_worker_context_emit_payload (FridaRemoteWorkerContext * rwc, gpointer code);
static void frida_remote_worker_context_destroy (FridaRemoteWorkerContext * rwc, FridaInjectionDetails * details);

static gboolean frida_remote_worker_context_has_resolved_all_kernel32_functions (const FridaRemoteWorkerContext * rwc);
static gboolean frida_remote_worker_context_collect_kernel32_export (const GumExportDetails * details, gpointer user_data);

static gboolean frida_file_exists_and_is_readable (const WCHAR * filename);

#ifdef HAVE_MAPPER
static gboolean frida_process_has_restricted_token (HANDLE process);
static HANDLE frida_create_loader_token (HANDLE process, GError ** error);
static void frida_load_runtime_dependencies (GumModuleResolver * resolver);
static gboolean frida_initialize_winsock (HANDLE process, GumModuleResolver * resolver, HANDLE token, GError ** error);
static gsize frida_emit_winsock_startup (gpointer code, GumAddress pc, GumAddress wsa_startup, GumAddress wsa_data);
static GumMapper * frida_map_library_section (const FridaLibrarySection * library, HANDLE source_process, GumNativeProcessMemory * target,
    GumModuleResolver * resolver, GError ** error);
static const gchar * frida_library_section_get_name (const FridaLibrarySection * library);
static gchar * frida_transfer_agent_pipe (const gchar * data, HANDLE process, HANDLE * remote_pipe, GError ** error);
static gsize frida_mapper_worker_context_emit_payload (FridaMapperWorkerContext * ctx, gpointer code);
#endif

void
_frida_windows_helper_backend_inject_library_file (guint32 pid, const gchar * path, const gchar * entrypoint, const gchar * data,
    void ** inject_instance, void ** waitable_thread_handle, GError ** error)
{
  gboolean success = FALSE;
  const gchar * failed_operation;
  NTSTATUS nt_status;
  FridaInjectionDetails details;
  DWORD desired_access;
  HANDLE thread_handle = NULL;
  gboolean rwc_initialized = FALSE;
  FridaRemoteWorkerContext rwc;
  FridaInjectInstance * instance;

  details.dll_path = (WCHAR *) g_utf8_to_utf16 (path, -1, NULL, NULL, NULL);
  details.entrypoint_name = entrypoint;
  details.entrypoint_data = data;
  details.process_handle = NULL;

  if (!frida_file_exists_and_is_readable (details.dll_path))
    goto invalid_path;

  frida_enable_debug_privilege ();

  desired_access =
      PROCESS_DUP_HANDLE    | /* duplicatable handle                  */
      PROCESS_VM_OPERATION  | /* for VirtualProtectEx and mem access  */
      PROCESS_VM_READ       | /*   ReadProcessMemory                  */
      PROCESS_VM_WRITE      | /*   WriteProcessMemory                 */
      PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION;

  details.process_handle = OpenProcess (desired_access, FALSE, pid);
  CHECK_OS_RESULT (details.process_handle, !=, NULL, "OpenProcess");

  if (frida_process_is_exiting (details.process_handle))
    goto process_gone;

  if (!frida_remote_worker_context_init (&rwc, &details, error))
    goto beach;
  rwc_initialized = TRUE;

  thread_handle = CreateRemoteThread (details.process_handle, NULL, 0, GUM_POINTER_TO_FUNCPTR (LPTHREAD_START_ROUTINE, rwc.entrypoint),
      rwc.argument, 0, NULL);
  if (thread_handle == NULL)
  {
    RtlCreateUserThreadFunc rtl_create_user_thread;
    RtlClientId client_id;

    rtl_create_user_thread = (RtlCreateUserThreadFunc) GetProcAddress (GetModuleHandleW (L"ntdll.dll"), "RtlCreateUserThread");
    nt_status = rtl_create_user_thread (details.process_handle, NULL, FALSE, 0, NULL, NULL,
        GUM_POINTER_TO_FUNCPTR (LPTHREAD_START_ROUTINE, rwc.entrypoint), rwc.argument, &thread_handle, &client_id);
    CHECK_NT_RESULT (nt_status, == , 0, "RtlCreateUserThread");
  }

  instance = g_slice_new (FridaInjectInstance);
  instance->process_handle = details.process_handle;
  details.process_handle = NULL;
  instance->free_address = rwc.entrypoint;
  instance->mappers = NULL;
  instance->stay_resident_address = (guint8 *) rwc.argument + G_STRUCT_OFFSET (FridaRemoteWorkerContext, stay_resident);
  *inject_instance = instance;

  *waitable_thread_handle = thread_handle;
  thread_handle = NULL;

  success = TRUE;

  goto beach;

  /* ERRORS */
invalid_path:
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_INVALID_ARGUMENT,
        "Unable to find DLL at '%s'",
        path);
    goto beach;
  }
process_gone:
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_PROCESS_NOT_FOUND,
        "Unable to find process with pid %u",
        pid);
    goto beach;
  }
os_failure:
  {
    DWORD os_error;

    os_error = GetLastError ();

    if (details.process_handle == NULL)
    {
      frida_propagate_open_process_error (pid, os_error, error);
    }
    else
    {
      g_set_error (error,
          FRIDA_ERROR,
          (os_error == ERROR_ACCESS_DENIED) ? FRIDA_ERROR_PERMISSION_DENIED : FRIDA_ERROR_NOT_SUPPORTED,
          "Unexpected error while attaching to process with pid %u (%s returned 0x%08lx)",
          pid, failed_operation, os_error);
    }

    goto beach;
  }
nt_failure:
  {
    gint code;

    if (nt_status == 0xC0000022) /* STATUS_ACCESS_DENIED */
      code = FRIDA_ERROR_PERMISSION_DENIED;
    else
      code = FRIDA_ERROR_NOT_SUPPORTED;

    g_set_error (error,
        FRIDA_ERROR,
        code,
        "Unexpected error while attaching to process with pid %u (%s returned 0x%08lx)",
        pid, failed_operation, nt_status);
    goto beach;
  }

beach:
  {
    if (!success && rwc_initialized)
      frida_remote_worker_context_destroy (&rwc, &details);

    if (thread_handle != NULL)
      CloseHandle (thread_handle);

    if (details.process_handle != NULL)
      CloseHandle (details.process_handle);

    g_free ((gpointer) details.dll_path);
  }
}

void
_frida_windows_helper_backend_free_inject_instance (void * inject_instance, gboolean * is_resident)
{
  FridaInjectInstance * instance = inject_instance;
  gboolean stay_resident;
  SIZE_T n_bytes_read;

  if (ReadProcessMemory (instance->process_handle, instance->stay_resident_address, &stay_resident, sizeof (stay_resident),
      &n_bytes_read) && n_bytes_read == sizeof (stay_resident))
  {
    *is_resident = stay_resident;
  }
  else
  {
    *is_resident = FALSE;
  }

  if (instance->mappers != NULL)
  {
    if (!*is_resident && !frida_process_is_exiting (instance->process_handle))
      g_ptr_array_foreach (instance->mappers, (GFunc) gum_mapper_unmap, NULL);
    g_ptr_array_unref (instance->mappers);
  }

  VirtualFreeEx (instance->process_handle, instance->free_address, 0, MEM_RELEASE);

  CloseHandle (instance->process_handle);

  g_slice_free (FridaInjectInstance, instance);
}

#ifdef HAVE_MAPPER

void
_frida_windows_helper_backend_inject_library_section (guint32 pid, guint32 source_pid, FridaLibrarySection * library,
    FridaLibrarySection * dependencies, gint dependencies_length, const gchar * entrypoint, const gchar * data,
    void ** inject_instance, void ** waitable_thread_handle, GError ** error)
{
  gboolean success = FALSE;
  const gchar * failed_operation;
  NTSTATUS nt_status;
  DWORD desired_access, old_protect;
  HANDLE source_handle = NULL, process_handle = NULL, loader_token = NULL, remote_pipe = NULL, thread_handle = NULL;
  GumNativeProcessMemory * target = NULL;
  GumWindowsModuleResolver * resolver = NULL;
  GPtrArray * mappers = NULL;
  GumMapper * mapper;
  GError * io_error = NULL;
  gint i;
  SIZE_T page_size, alloc_size;
  guint code_size;
  gpointer code = NULL, remote_code = NULL, argument;
  gchar * agent_data = NULL;
  FridaMapperWorkerContext ctx;
  FridaInjectInstance * instance;

  gum_init ();

  frida_enable_debug_privilege ();

  desired_access =
      PROCESS_DUP_HANDLE    |
      PROCESS_VM_OPERATION  |
      PROCESS_VM_READ       |
      PROCESS_VM_WRITE      |
      PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION;

  process_handle = OpenProcess (desired_access, FALSE, pid);
  CHECK_OS_RESULT (process_handle, !=, NULL, "OpenProcess");

  if (frida_process_is_exiting (process_handle))
    goto process_gone;

  source_handle = OpenProcess (PROCESS_DUP_HANDLE, FALSE, source_pid);
  CHECK_OS_RESULT (source_handle, !=, NULL, "OpenProcess");

  target = gum_native_process_memory_new_remote (pid, process_handle);
  resolver = gum_windows_module_resolver_new (process_handle);

  if (frida_process_has_restricted_token (process_handle))
  {
    loader_token = frida_create_loader_token (process_handle, &io_error);
    if (loader_token == NULL)
      goto propagate_io_error;
    gum_windows_module_resolver_set_impersonation_token (resolver, loader_token);
    frida_load_runtime_dependencies (GUM_MODULE_RESOLVER (resolver));
    if (!frida_initialize_winsock (process_handle, GUM_MODULE_RESOLVER (resolver), loader_token, &io_error))
      goto propagate_io_error;
  }

  memset (&ctx, 0, sizeof (ctx));

  mappers = g_ptr_array_new_full (dependencies_length + 1, g_object_unref);
  for (i = 0; i != dependencies_length; i++)
  {
    const gchar * name;

    mapper = frida_map_library_section (&dependencies[i], source_handle, target, GUM_MODULE_RESOLVER (resolver), NULL);
    if (mapper == NULL)
      continue;
    g_ptr_array_add (mappers, mapper);

    name = frida_library_section_get_name (&dependencies[i]);
    if (strcmp (name, "dbghelp.dll") == 0)
      ctx.injector_state.dbghelp_range = *gum_mapper_get_range (mapper);
    else if (strcmp (name, "symsrv.dll") == 0)
      ctx.injector_state.symsrv_range = *gum_mapper_get_range (mapper);
  }

  mapper = frida_map_library_section (library, source_handle, target, GUM_MODULE_RESOLVER (resolver), &io_error);
  if (mapper == NULL)
    goto propagate_io_error;
  g_ptr_array_add (mappers, mapper);

  page_size = gum_query_page_size ();

  /* Executable so debugger can be used to inspect code */
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RWX);

  agent_data = frida_transfer_agent_pipe (data, process_handle, &remote_pipe, &io_error);
  if (agent_data == NULL)
    goto propagate_io_error;
  StringCbCopyA (ctx.entrypoint_data, sizeof (ctx.entrypoint_data), agent_data);
  ctx.num_libraries = mappers->len;
  for (i = 0; i != (gint) mappers->len; i++)
  {
    GumMapper * m = g_ptr_array_index (mappers, i);

    ctx.constructors[i] = GSIZE_TO_POINTER (gum_mapper_constructor (m));
    ctx.destructors[i] = GSIZE_TO_POINTER (gum_mapper_destructor (m));
  }
  ctx.entrypoint = GSIZE_TO_POINTER (gum_mapper_resolve (mapper, entrypoint));

  code_size = frida_mapper_worker_context_emit_payload (&ctx, code);
  g_assert (code_size <= page_size);

  alloc_size = page_size + sizeof (FridaMapperWorkerContext);
  remote_code = VirtualAllocEx (process_handle, NULL, alloc_size, MEM_COMMIT, PAGE_READWRITE);
  CHECK_OS_RESULT (remote_code, !=, NULL, "VirtualAllocEx");

  CHECK_OS_RESULT (WriteProcessMemory (process_handle, remote_code, code, code_size, NULL), !=, 0, "WriteProcessMemory");

  argument = GSIZE_TO_POINTER (GPOINTER_TO_SIZE (remote_code) + page_size);
  ctx.injector_state.mapped_range = *gum_mapper_get_range (mapper);
  ctx.injector_state.worker_range.base_address = GUM_ADDRESS (remote_code);
  ctx.injector_state.worker_range.size = alloc_size;
  CHECK_OS_RESULT (WriteProcessMemory (process_handle, argument, &ctx, sizeof (ctx), NULL), !=, 0, "WriteProcessMemory");

  CHECK_OS_RESULT (VirtualProtectEx (process_handle, remote_code, page_size, PAGE_EXECUTE_READ, &old_protect), !=, 0, "VirtualProtectEx");

  gum_memory_free (code, page_size);
  code = NULL;

  thread_handle = CreateRemoteThread (process_handle, NULL, 0, GUM_POINTER_TO_FUNCPTR (LPTHREAD_START_ROUTINE, remote_code),
      argument, 0, NULL);
  if (thread_handle == NULL)
  {
    RtlCreateUserThreadFunc rtl_create_user_thread;
    RtlClientId client_id;

    rtl_create_user_thread = (RtlCreateUserThreadFunc) GetProcAddress (GetModuleHandleW (L"ntdll.dll"), "RtlCreateUserThread");
    nt_status = rtl_create_user_thread (process_handle, NULL, FALSE, 0, NULL, NULL,
        GUM_POINTER_TO_FUNCPTR (LPTHREAD_START_ROUTINE, remote_code), argument, &thread_handle, &client_id);
    CHECK_NT_RESULT (nt_status, ==, 0, "RtlCreateUserThread");
  }

  instance = g_slice_new (FridaInjectInstance);
  instance->process_handle = process_handle;
  process_handle = NULL;
  instance->free_address = remote_code;
  remote_code = NULL;
  instance->mappers = g_steal_pointer (&mappers);
  instance->stay_resident_address = (guint8 *) argument + G_STRUCT_OFFSET (FridaMapperWorkerContext, stay_resident);
  *inject_instance = instance;

  *waitable_thread_handle = thread_handle;
  thread_handle = NULL;

  success = TRUE;

  goto beach;

  /* ERRORS */
process_gone:
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_PROCESS_NOT_FOUND,
        "Unable to find process with pid %u",
        pid);
    goto beach;
  }
propagate_io_error:
  {
    g_propagate_error (error, io_error);
    goto beach;
  }
os_failure:
  {
    DWORD os_error = GetLastError ();

    if (process_handle == NULL)
    {
      frida_propagate_open_process_error (pid, os_error, error);
    }
    else
    {
      g_set_error (error,
          FRIDA_ERROR,
          (os_error == ERROR_ACCESS_DENIED) ? FRIDA_ERROR_PERMISSION_DENIED : FRIDA_ERROR_NOT_SUPPORTED,
          "Unexpected error while attaching to process with pid %u (%s returned 0x%08lx)",
          pid, failed_operation, os_error);
    }

    goto beach;
  }
nt_failure:
  {
    gint code_value;

    if (nt_status == 0xC0000022) /* STATUS_ACCESS_DENIED */
      code_value = FRIDA_ERROR_PERMISSION_DENIED;
    else
      code_value = FRIDA_ERROR_NOT_SUPPORTED;

    g_set_error (error,
        FRIDA_ERROR,
        code_value,
        "Unexpected error while attaching to process with pid %u (%s returned 0x%08lx)",
        pid, failed_operation, nt_status);
    goto beach;
  }

beach:
  {
    if (!success && remote_code != NULL)
      VirtualFreeEx (process_handle, remote_code, 0, MEM_RELEASE);
    if (!success && remote_pipe != NULL)
      DuplicateHandle (process_handle, remote_pipe, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
    if (!success && mappers != NULL)
      g_ptr_array_foreach (mappers, (GFunc) gum_mapper_unmap, NULL);

    if (code != NULL)
      gum_memory_free (code, page_size);

    g_free (agent_data);
    g_clear_pointer (&mappers, g_ptr_array_unref);
    g_clear_object (&resolver);
    g_clear_object (&target);

    if (thread_handle != NULL)
      CloseHandle (thread_handle);
    if (loader_token != NULL)
      CloseHandle (loader_token);
    if (source_handle != NULL)
      CloseHandle (source_handle);
    if (process_handle != NULL)
      CloseHandle (process_handle);
  }
}

static gboolean
frida_process_has_restricted_token (HANDLE process)
{
  gboolean restricted;
  HANDLE token;

  if (!OpenProcessToken (process, TOKEN_QUERY, &token))
    return FALSE;

  restricted = IsTokenRestricted (token);

  CloseHandle (token);

  return restricted;
}

static HANDLE
frida_create_loader_token (HANDLE process, GError ** error)
{
  HANDLE result = NULL;
  const gchar * failed_operation;
  NTSTATUS (NTAPI * query_information_process) (HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
  FridaProcessBasicInformation basic_info;
  HANDLE parent = NULL, parent_token = NULL, restricted_token = NULL, process_token = NULL;
  guint i;
  const WELL_KNOWN_SID_TYPE restricting_sid_types[] = {
    WinWorldSid,
    WinBuiltinUsersSid,
    WinAuthenticatedUserSid,
    WinRestrictedCodeSid,
  };
  guint8 restricting_sid_storage[G_N_ELEMENTS (restricting_sid_types)][SECURITY_MAX_SID_SIZE];
  SID_AND_ATTRIBUTES restricting_sids[G_N_ELEMENTS (restricting_sid_types)];
  DWORD label_size;
  TOKEN_MANDATORY_LABEL * label = NULL;

  query_information_process = (gpointer) GetProcAddress (GetModuleHandleW (L"ntdll.dll"), "NtQueryInformationProcess");
  query_information_process (process, ProcessBasicInformation, &basic_info, sizeof (basic_info), NULL);

  parent = OpenProcess (PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD) basic_info.inherited_from_unique_process_id);
  CHECK_OS_RESULT (parent, !=, NULL, "OpenProcess");

  CHECK_OS_RESULT (OpenProcessToken (parent, TOKEN_DUPLICATE | TOKEN_QUERY, &parent_token), !=, FALSE, "OpenProcessToken");

  for (i = 0; i != G_N_ELEMENTS (restricting_sid_types); i++)
  {
    DWORD sid_size = SECURITY_MAX_SID_SIZE;

    CreateWellKnownSid (restricting_sid_types[i], NULL, restricting_sid_storage[i], &sid_size);
    restricting_sids[i].Sid = restricting_sid_storage[i];
    restricting_sids[i].Attributes = 0;
  }

  CHECK_OS_RESULT (CreateRestrictedToken (parent_token, 0, 0, NULL, 0, NULL, G_N_ELEMENTS (restricting_sids), restricting_sids,
      &restricted_token), !=, FALSE, "CreateRestrictedToken");

  CHECK_OS_RESULT (DuplicateTokenEx (restricted_token, TOKEN_IMPERSONATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT, NULL,
      SecurityImpersonation, TokenImpersonation, &result), !=, FALSE, "DuplicateTokenEx");

  CHECK_OS_RESULT (OpenProcessToken (process, TOKEN_QUERY, &process_token), !=, FALSE, "OpenProcessToken");

  GetTokenInformation (process_token, TokenIntegrityLevel, NULL, 0, &label_size);
  label = g_malloc (label_size);
  CHECK_OS_RESULT (GetTokenInformation (process_token, TokenIntegrityLevel, label, label_size, &label_size), !=, FALSE,
      "GetTokenInformation");

  CHECK_OS_RESULT (SetTokenInformation (result, TokenIntegrityLevel, label, label_size), !=, FALSE, "SetTokenInformation");

  goto beach;

os_failure:
  {
    DWORD os_error = GetLastError ();

    g_set_error (error,
        FRIDA_ERROR,
        (os_error == ERROR_ACCESS_DENIED) ? FRIDA_ERROR_PERMISSION_DENIED : FRIDA_ERROR_NOT_SUPPORTED,
        "Unable to create token for loading dependencies into sandboxed process (%s returned 0x%08lx)",
        failed_operation, os_error);

    if (result != NULL)
    {
      CloseHandle (result);
      result = NULL;
    }

    goto beach;
  }
beach:
  {
    g_free (label);

    if (process_token != NULL)
      CloseHandle (process_token);
    if (restricted_token != NULL)
      CloseHandle (restricted_token);
    if (parent_token != NULL)
      CloseHandle (parent_token);
    if (parent != NULL)
      CloseHandle (parent);

    return result;
  }
}

static void
frida_load_runtime_dependencies (GumModuleResolver * resolver)
{
  const gchar * names[] = {
    "cryptbase.dll",
    "mswsock.dll",
  };
  guint i;

  for (i = 0; i != G_N_ELEMENTS (names); i++)
  {
    GumModule * module = gum_module_resolver_find_module_by_name (resolver, names[i]);
    g_clear_object (&module);
  }
}

static gboolean
frida_initialize_winsock (HANDLE process, GumModuleResolver * resolver, HANDLE token, GError ** error)
{
  gboolean success = FALSE;
  const gchar * failed_operation;
  GumModule * ws2_32;
  GumAddress wsa_startup;
  SIZE_T page_size;
  gpointer remote_code = NULL, remote_data, code = NULL;
  gsize code_size;
  DWORD old_protect;
  HANDLE thread = NULL;
  DWORD result;

  ws2_32 = gum_module_resolver_find_module_by_name (resolver, "ws2_32.dll");
  wsa_startup = gum_module_find_export_by_name (ws2_32, "WSAStartup");
  g_object_unref (ws2_32);

  page_size = gum_query_page_size ();

  remote_code = VirtualAllocEx (process, NULL, 2 * page_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  CHECK_OS_RESULT (remote_code, !=, NULL, "VirtualAllocEx");
  remote_data = (guint8 *) remote_code + page_size;

  code = g_malloc (page_size);
  code_size = frida_emit_winsock_startup (code, GUM_ADDRESS (remote_code), wsa_startup, GUM_ADDRESS (remote_data));

  CHECK_OS_RESULT (WriteProcessMemory (process, remote_code, code, code_size, NULL), !=, 0, "WriteProcessMemory");
  CHECK_OS_RESULT (VirtualProtectEx (process, remote_code, page_size, PAGE_EXECUTE_READ, &old_protect), !=, 0, "VirtualProtectEx");

  thread = CreateRemoteThread (process, NULL, 0, GUM_POINTER_TO_FUNCPTR (LPTHREAD_START_ROUTINE, remote_code), NULL,
      CREATE_SUSPENDED, NULL);
  CHECK_OS_RESULT (thread, !=, NULL, "CreateRemoteThread");

  SetThreadToken (&thread, token);
  ResumeThread (thread);

  WaitForSingleObject (thread, INFINITE);
  GetExitCodeThread (thread, &result);
  if (result != 0)
    goto winsock_failure;

  success = TRUE;
  goto beach;

os_failure:
  {
    DWORD os_error = GetLastError ();

    g_set_error (error,
        FRIDA_ERROR,
        (os_error == ERROR_ACCESS_DENIED) ? FRIDA_ERROR_PERMISSION_DENIED : FRIDA_ERROR_NOT_SUPPORTED,
        "Unable to initialize Winsock in sandboxed process (%s returned 0x%08lx)",
        failed_operation, os_error);
    goto beach;
  }
winsock_failure:
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_NOT_SUPPORTED,
        "Unable to initialize Winsock in sandboxed process (WSAStartup returned %lu)",
        result);
    goto beach;
  }
beach:
  {
    if (thread != NULL)
      CloseHandle (thread);

    g_free (code);

    if (remote_code != NULL)
      VirtualFreeEx (process, remote_code, 0, MEM_RELEASE);

    return success;
  }
}

static gsize
frida_emit_winsock_startup (gpointer code, GumAddress pc, GumAddress wsa_startup, GumAddress wsa_data)
{
  gsize code_size;
#ifdef HAVE_ARM64
  GumArm64Writer cw;

  gum_arm64_writer_init (&cw, code);
  cw.pc = pc;

  gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X0, MAKEWORD (2, 2));
  gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X1, wsa_data);
  gum_arm64_writer_put_ldr_reg_address (&cw, ARM64_REG_X16, wsa_startup);
  gum_arm64_writer_put_br_reg (&cw, ARM64_REG_X16);

  gum_arm64_writer_flush (&cw);
  code_size = gum_arm64_writer_offset (&cw);
  gum_arm64_writer_clear (&cw);
#else
  GumX86Writer cw;

  gum_x86_writer_init (&cw, code);
  cw.pc = pc;

# if GLIB_SIZEOF_VOID_P == 8
  gum_x86_writer_put_mov_reg_u32 (&cw, GUM_X86_ECX, MAKEWORD (2, 2));
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_RDX, wsa_data);
  gum_x86_writer_put_mov_reg_address (&cw, GUM_X86_RAX, wsa_startup);
  gum_x86_writer_put_jmp_reg (&cw, GUM_X86_RAX);
# else
  gum_x86_writer_put_call_address_with_arguments (&cw, GUM_CALL_SYSAPI, wsa_startup, 2,
      GUM_ARG_ADDRESS, (GumAddress) MAKEWORD (2, 2),
      GUM_ARG_ADDRESS, wsa_data);
  gum_x86_writer_put_ret_imm (&cw, sizeof (gpointer));
# endif

  code_size = gum_x86_writer_offset (&cw);
  gum_x86_writer_clear (&cw);
#endif

  return code_size;
}

static GumMapper *
frida_map_library_section (const FridaLibrarySection * library, HANDLE source_process, GumNativeProcessMemory * target,
    GumModuleResolver * resolver, GError ** error)
{
  HANDLE section;
  GBytes * blob;
  GumMapper * mapper = NULL;
  GError * gum_error = NULL;

  if (!DuplicateHandle (source_process, GSIZE_TO_POINTER (library->section), GetCurrentProcess (), &section, 0, FALSE,
      DUPLICATE_SAME_ACCESS))
  {
    goto duplicate_failed;
  }

  blob = gum_windows_bytes_new_from_section (section, 0, library->size, &gum_error);
  CloseHandle (section);
  if (blob == NULL)
    goto gum_failure;

  mapper = gum_mapper_new_take_blob (frida_library_section_get_name (library), blob, resolver, &gum_error);
  if (mapper == NULL)
    goto gum_failure;
  gum_mapper_set_target (mapper, GUM_PROCESS_MEMORY (target));

  if (!gum_mapper_map (mapper, 0, NULL, &gum_error))
    goto gum_failure;

  return mapper;

duplicate_failed:
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_NOT_SUPPORTED,
        "Unable to duplicate section handle (0x%08lx)",
        GetLastError ());
    return NULL;
  }
gum_failure:
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_NOT_SUPPORTED,
        "%s",
        gum_error->message);
    g_error_free (gum_error);
    g_clear_object (&mapper);
    return NULL;
  }
}

static const gchar *
frida_library_section_get_name (const FridaLibrarySection * library)
{
  const gchar * separator = strrchr (library->name, '\\');

  return (separator != NULL) ? separator + 1 : library->name;
}

static gchar *
frida_transfer_agent_pipe (const gchar * data, HANDLE process, HANDLE * remote_pipe, GError ** error)
{
  gchar * result = NULL;
  const gchar * options;
  gchar * address, * remote_address;
  GError * pipe_error = NULL;

  if (!g_str_has_prefix (data, "pipe:"))
    return g_strdup (data);

  options = data + strcspn (data, "|");
  address = g_strndup (data, options - data);

  remote_address = frida_windows_pipe_transfer_to_process (address, process, remote_pipe, &pipe_error);
  if (remote_address != NULL)
  {
    result = g_strconcat (remote_address, options, NULL);
  }
  else
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_NOT_SUPPORTED,
        "%s",
        pipe_error->message);
    g_error_free (pipe_error);
  }

  g_free (remote_address);
  g_free (address);

  return result;
}

static gsize
frida_mapper_worker_context_emit_payload (FridaMapperWorkerContext * ctx, gpointer code)
{
  gsize code_size;
  const gchar * skip_destructors = "skip_destructors";
  guint i;
#ifdef HAVE_ARM64
  GumArm64Writer cw;

  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_SP);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_X20);

  /* x19 = (FridaMapperWorkerContext *) lpParameter */
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_X0);

  /* x19->constructors[i] () */
  for (i = 0; i != ctx->num_libraries; i++)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X8, ARM64_REG_X19,
        G_STRUCT_OFFSET (FridaMapperWorkerContext, constructors) + (i * sizeof (gpointer)));
    gum_arm64_writer_put_blr_reg_no_auth (&cw, ARM64_REG_X8);
  }

  /* x19->entrypoint (&x19->entrypoint_data, &x19->stay_resident, &x19->injector_state) */
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X0, ARM64_REG_X19, G_STRUCT_OFFSET (FridaMapperWorkerContext, entrypoint_data));
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X1, ARM64_REG_X19, G_STRUCT_OFFSET (FridaMapperWorkerContext, stay_resident));
  gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_X2, ARM64_REG_X19, G_STRUCT_OFFSET (FridaMapperWorkerContext, injector_state));
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X8, ARM64_REG_X19, G_STRUCT_OFFSET (FridaMapperWorkerContext, entrypoint));
  gum_arm64_writer_put_blr_reg_no_auth (&cw, ARM64_REG_X8);

  /* if (!x19->stay_resident) x19->destructors[i] (), in reverse */
  gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_W0, ARM64_REG_X19, G_STRUCT_OFFSET (FridaMapperWorkerContext, stay_resident));
  gum_arm64_writer_put_cbnz_reg_label (&cw, ARM64_REG_W0, skip_destructors);
  for (i = ctx->num_libraries; i != 0; i--)
  {
    gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_X8, ARM64_REG_X19,
        G_STRUCT_OFFSET (FridaMapperWorkerContext, destructors) + ((i - 1) * sizeof (gpointer)));
    gum_arm64_writer_put_blr_reg_no_auth (&cw, ARM64_REG_X8);
  }

  gum_arm64_writer_put_label (&cw, skip_destructors);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_X0, ARM64_REG_XZR);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_X20);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  code_size = gum_arm64_writer_offset (&cw);
  gum_arm64_writer_clear (&cw);
#else
  GumX86Writer cw;

  gum_x86_writer_init (&cw, code);

  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XSI);
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XDI); /* Alignment padding */

  /* xbx = (FridaMapperWorkerContext *) lpParameter */
#if GLIB_SIZEOF_VOID_P == 4
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_EBX, GUM_X86_ESP, (3 + 1) * sizeof (gpointer));
#else
  gum_x86_writer_put_mov_reg_reg (&cw, GUM_X86_RBX, GUM_X86_RCX);
#endif

  /* xbx->constructors[i] () */
  for (i = 0; i != ctx->num_libraries; i++)
  {
    gum_x86_writer_put_call_reg_offset_ptr_with_arguments (&cw, GUM_CALL_CAPI,
        GUM_X86_XBX, G_STRUCT_OFFSET (FridaMapperWorkerContext, constructors) + (i * sizeof (gpointer)),
        0);
  }

  /* xbx->entrypoint (&xbx->entrypoint_data, &xbx->stay_resident, &xbx->injector_state) */
  gum_x86_writer_put_lea_reg_reg_offset (&cw, GUM_X86_XCX,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaMapperWorkerContext, entrypoint_data));
  gum_x86_writer_put_lea_reg_reg_offset (&cw, GUM_X86_XDX,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaMapperWorkerContext, stay_resident));
  gum_x86_writer_put_lea_reg_reg_offset (&cw, GUM_X86_XSI,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaMapperWorkerContext, injector_state));
  gum_x86_writer_put_call_reg_offset_ptr_with_arguments (&cw, GUM_CALL_CAPI,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaMapperWorkerContext, entrypoint),
      3,
      GUM_ARG_REGISTER, GUM_X86_XCX,
      GUM_ARG_REGISTER, GUM_X86_XDX,
      GUM_ARG_REGISTER, GUM_X86_XSI);

  /* if (!xbx->stay_resident) xbx->destructors[i] (), in reverse */
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_EAX,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaMapperWorkerContext, stay_resident));
  gum_x86_writer_put_test_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JNE, skip_destructors, GUM_NO_HINT);

  for (i = ctx->num_libraries; i != 0; i--)
  {
    gum_x86_writer_put_call_reg_offset_ptr_with_arguments (&cw, GUM_CALL_CAPI,
        GUM_X86_XBX, G_STRUCT_OFFSET (FridaMapperWorkerContext, destructors) + ((i - 1) * sizeof (gpointer)),
        0);
  }

  gum_x86_writer_put_label (&cw, skip_destructors);
  gum_x86_writer_put_xor_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XDI);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XSI);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_flush (&cw);
  code_size = gum_x86_writer_offset (&cw);
  gum_x86_writer_clear (&cw);
#endif

  return code_size;
}

#endif

static void
frida_propagate_open_process_error (guint32 pid, DWORD os_error, GError ** error)
{
  if (os_error == ERROR_INVALID_PARAMETER)
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_PROCESS_NOT_FOUND,
        "Unable to find process with pid %u",
        pid);
  }
  else if (os_error == ERROR_ACCESS_DENIED)
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_PERMISSION_DENIED,
        "Unable to access process with pid %u from the current user account",
        pid);
  }
  else
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_NOT_SUPPORTED,
        "Unable to access process with pid %u due to an unexpected error (OpenProcess returned 0x%08lx)",
        pid, os_error);
  }
}

static gboolean
frida_enable_debug_privilege (void)
{
  static gboolean enabled = FALSE;
  gboolean success = FALSE;
  HANDLE token = NULL;
  TOKEN_PRIVILEGES privileges;
  LUID_AND_ATTRIBUTES * p = &privileges.Privileges[0];

  if (enabled)
    return TRUE;

  if (!OpenProcessToken (GetCurrentProcess (), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &token))
    goto beach;

  privileges.PrivilegeCount = 1;
  if (!LookupPrivilegeValueW (NULL, L"SeDebugPrivilege", &p->Luid))
    goto beach;
  p->Attributes = SE_PRIVILEGE_ENABLED;

  if (!AdjustTokenPrivileges (token, FALSE, &privileges, 0, NULL, NULL))
    goto beach;

  if (GetLastError () == ERROR_NOT_ALL_ASSIGNED)
    goto beach;

  enabled = TRUE;
  success = TRUE;

beach:
  if (token != NULL)
    CloseHandle (token);

  return success;
}

static gboolean
frida_process_is_exiting (HANDLE process)
{
  DWORD exit_code;

  return GetExitCodeProcess (process, &exit_code) && exit_code != STILL_ACTIVE;
}

static gboolean
frida_remote_worker_context_init (FridaRemoteWorkerContext * rwc, FridaInjectionDetails * details, GError ** error)
{
  gpointer code;
  guint code_size;
  GumModule * kernel32;
  SIZE_T page_size, alloc_size;
  DWORD old_protect;

  gum_init ();

  page_size = gum_query_page_size ();

  /* Executable so debugger can be used to inspect code */
  code = gum_memory_allocate (NULL, page_size, page_size, GUM_PAGE_RWX);
  code_size = frida_remote_worker_context_emit_payload (rwc, code);

  memset (rwc, 0, sizeof (FridaRemoteWorkerContext));

  kernel32 = gum_process_find_module_by_name ("kernel32.dll");
  gum_module_enumerate_exports (kernel32, frida_remote_worker_context_collect_kernel32_export, rwc);
  g_object_unref (kernel32);
  if (!frida_remote_worker_context_has_resolved_all_kernel32_functions (rwc))
    goto failed_to_resolve_kernel32_functions;

  StringCbCopyW (rwc->dll_path, sizeof (rwc->dll_path), details->dll_path);
  StringCbCopyA (rwc->entrypoint_name, sizeof (rwc->entrypoint_name), details->entrypoint_name);
  StringCbCopyA (rwc->entrypoint_data, sizeof (rwc->entrypoint_data), details->entrypoint_data);

  g_assert (code_size <= page_size);

  alloc_size = page_size + sizeof (FridaRemoteWorkerContext);
  rwc->entrypoint = VirtualAllocEx (details->process_handle, NULL, alloc_size, MEM_COMMIT, PAGE_READWRITE);
  if (rwc->entrypoint == NULL)
    goto virtual_alloc_ex_failed;

  if (!WriteProcessMemory (details->process_handle, rwc->entrypoint, code, code_size, NULL))
    goto write_process_memory_failed;

  rwc->argument = GSIZE_TO_POINTER (GPOINTER_TO_SIZE (rwc->entrypoint) + page_size);
  rwc->injector_state.worker_range.base_address = GUM_ADDRESS (rwc->entrypoint);
  rwc->injector_state.worker_range.size = alloc_size;
  if (!WriteProcessMemory (details->process_handle, rwc->argument, rwc, sizeof (FridaRemoteWorkerContext), NULL))
    goto write_process_memory_failed;

  if (!VirtualProtectEx (details->process_handle, rwc->entrypoint, page_size, PAGE_EXECUTE_READ, &old_protect))
    goto virtual_protect_ex_failed;

  gum_memory_free (code, page_size);

  return TRUE;

  /* ERRORS */
failed_to_resolve_kernel32_functions:
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_NOT_SUPPORTED,
        "Unexpected error while resolving kernel32 functions");
    goto error_common;
  }
virtual_alloc_ex_failed:
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_NOT_SUPPORTED,
        "Unexpected error allocating memory in target process (VirtualAllocEx returned 0x%08lx)",
        GetLastError ());
    goto error_common;
  }
write_process_memory_failed:
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_NOT_SUPPORTED,
        "Unexpected error writing to memory in target process (WriteProcessMemory returned 0x%08lx)",
        GetLastError ());
    goto error_common;
  }
virtual_protect_ex_failed:
  {
    g_set_error (error,
        FRIDA_ERROR,
        FRIDA_ERROR_NOT_SUPPORTED,
        "Unexpected error changing memory permission in target process (VirtualProtectEx returned 0x%08lx)",
        GetLastError ());
    goto error_common;
  }
error_common:
  {
    frida_remote_worker_context_destroy (rwc, details);
    gum_memory_free (code, page_size);

    return FALSE;
  }
}

#define EMIT_ARM64_LOAD(reg, field) \
    gum_arm64_writer_put_ldr_reg_reg_offset (&cw, ARM64_REG_##reg, ARM64_REG_X20, G_STRUCT_OFFSET (FridaRemoteWorkerContext, field))
#define EMIT_ARM64_LOAD_ADDRESS_OF(reg, field) \
    gum_arm64_writer_put_add_reg_reg_imm (&cw, ARM64_REG_##reg, ARM64_REG_X20, G_STRUCT_OFFSET (FridaRemoteWorkerContext, field))
#define EMIT_ARM64_MOVE(dstreg, srcreg) \
    gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_##dstreg, ARM64_REG_##srcreg)
#define EMIT_ARM64_CALL(reg) \
    gum_arm64_writer_put_blr_reg_no_auth (&cw, ARM64_REG_##reg)

static gsize
frida_remote_worker_context_emit_payload (FridaRemoteWorkerContext * rwc, gpointer code)
{
  gsize code_size;
  const gchar * loadlibrary_failed = "loadlibrary_failed";
  const gchar * skip_unload = "skip_unload";
  const gchar * return_result = "return_result";
#ifdef HAVE_ARM64
  GumArm64Writer cw;

  gum_arm64_writer_init (&cw, code);

  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);
  gum_arm64_writer_put_mov_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_SP);
  gum_arm64_writer_put_push_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_X20);

  /* x20 = (FridaRemoteWorkerContext *) lpParameter */
  EMIT_ARM64_MOVE (X20, X0);

  /* x19 = LoadLibrary (x20->dll_path) */
  EMIT_ARM64_LOAD_ADDRESS_OF (X0, dll_path);
  EMIT_ARM64_LOAD (X8, load_library_impl);
  EMIT_ARM64_CALL (X8);
  gum_arm64_writer_put_cbz_reg_label (&cw, ARM64_REG_X0, loadlibrary_failed);
  EMIT_ARM64_MOVE (X19, X0);

  /* x8 = GetProcAddress (x19, x20->entrypoint_name) */
  EMIT_ARM64_MOVE (X0, X19);
  EMIT_ARM64_LOAD_ADDRESS_OF (X1, entrypoint_name);
  EMIT_ARM64_LOAD (X8, get_proc_address_impl);
  EMIT_ARM64_CALL (X8);
  EMIT_ARM64_MOVE (X8, X0);

  /* x8 (x20->entrypoint_data, &x20->stay_resident, &x20->injector_state) */
  EMIT_ARM64_LOAD_ADDRESS_OF (X0, entrypoint_data);
  EMIT_ARM64_LOAD_ADDRESS_OF (X1, stay_resident);
  EMIT_ARM64_LOAD_ADDRESS_OF (X2, injector_state);
  EMIT_ARM64_CALL (X8);

  /* if (!x20->stay_resident) { */
  EMIT_ARM64_LOAD (X0, stay_resident);
  gum_arm64_writer_put_cbnz_reg_label (&cw, ARM64_REG_X0, skip_unload);

  /* FreeLibrary (xsi) */
  EMIT_ARM64_MOVE (X0, X19);
  EMIT_ARM64_LOAD (X8, free_library_impl);
  EMIT_ARM64_CALL (X8);

  /* } */
  gum_arm64_writer_put_label (&cw, skip_unload);

  /* result = ERROR_SUCCESS */
  EMIT_ARM64_MOVE (X0, XZR);
  gum_arm64_writer_put_b_label (&cw, return_result);

  gum_arm64_writer_put_label (&cw, loadlibrary_failed);
  /* result = GetLastError() */
  EMIT_ARM64_LOAD (X8, get_last_error_impl);
  EMIT_ARM64_CALL (X8);

  gum_arm64_writer_put_label (&cw, return_result);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_X19, ARM64_REG_X20);
  gum_arm64_writer_put_pop_reg_reg (&cw, ARM64_REG_FP, ARM64_REG_LR);
  gum_arm64_writer_put_ret (&cw);

  gum_arm64_writer_flush (&cw);
  code_size = gum_arm64_writer_offset (&cw);
  gum_arm64_writer_clear (&cw);
#else
  GumX86Writer cw;

  gum_x86_writer_init (&cw, code);

  /* Will clobber these */
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XSI);
  gum_x86_writer_put_push_reg (&cw, GUM_X86_XDI); /* Alignment padding */

  /* xbx = (FridaRemoteWorkerContext *) lpParameter */
#if GLIB_SIZEOF_VOID_P == 4
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_EBX, GUM_X86_ESP, (3 + 1) * sizeof (gpointer));
#else
  gum_x86_writer_put_mov_reg_reg (&cw, GUM_X86_RBX, GUM_X86_RCX);
#endif

  /* xsi = LoadLibrary (xbx->dll_path) */
  gum_x86_writer_put_lea_reg_reg_offset (&cw, GUM_X86_XCX,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, dll_path));
  gum_x86_writer_put_call_reg_offset_ptr_with_arguments (&cw, GUM_CALL_SYSAPI,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, load_library_impl),
      1,
      GUM_ARG_REGISTER, GUM_X86_XCX);
  gum_x86_writer_put_test_reg_reg (&cw, GUM_X86_XAX, GUM_X86_XAX);
  gum_x86_writer_put_jcc_near_label (&cw, X86_INS_JE, loadlibrary_failed, GUM_UNLIKELY);
  gum_x86_writer_put_mov_reg_reg (&cw, GUM_X86_XSI, GUM_X86_XAX);

  /* xax = GetProcAddress (xsi, xbx->entrypoint_name) */
  gum_x86_writer_put_lea_reg_reg_offset (&cw, GUM_X86_XDX,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, entrypoint_name));
  gum_x86_writer_put_call_reg_offset_ptr_with_arguments (&cw, GUM_CALL_SYSAPI,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, get_proc_address_impl),
      2,
      GUM_ARG_REGISTER, GUM_X86_XSI,
      GUM_ARG_REGISTER, GUM_X86_XDX);

  /* xax (xbx->entrypoint_data, &xbx->stay_resident, &xbx->injector_state) */
  gum_x86_writer_put_lea_reg_reg_offset (&cw, GUM_X86_XCX,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, entrypoint_data));
  gum_x86_writer_put_lea_reg_reg_offset (&cw, GUM_X86_XDX,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, stay_resident));
  gum_x86_writer_put_lea_reg_reg_offset (&cw, GUM_X86_XDI,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, injector_state));
  gum_x86_writer_put_call_reg_with_arguments (&cw, GUM_CALL_CAPI, GUM_X86_XAX,
      3,
      GUM_ARG_REGISTER, GUM_X86_XCX,
      GUM_ARG_REGISTER, GUM_X86_XDX,
      GUM_ARG_REGISTER, GUM_X86_XDI);

  /* if (!xbx->stay_resident) { */
  gum_x86_writer_put_mov_reg_reg_offset_ptr (&cw, GUM_X86_EAX,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, stay_resident));
  gum_x86_writer_put_test_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_jcc_short_label (&cw, X86_INS_JNE, skip_unload, GUM_NO_HINT);

  /* FreeLibrary (xsi) */
  gum_x86_writer_put_call_reg_offset_ptr_with_arguments (&cw, GUM_CALL_SYSAPI,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, free_library_impl),
      1,
      GUM_ARG_REGISTER, GUM_X86_XSI);

  /* } */
  gum_x86_writer_put_label (&cw, skip_unload);

  /* result = ERROR_SUCCESS */
  gum_x86_writer_put_xor_reg_reg (&cw, GUM_X86_EAX, GUM_X86_EAX);
  gum_x86_writer_put_jmp_short_label (&cw, return_result);

  gum_x86_writer_put_label (&cw, loadlibrary_failed);
  /* result = GetLastError() */
  gum_x86_writer_put_call_reg_offset_ptr_with_arguments (&cw, GUM_CALL_SYSAPI,
      GUM_X86_XBX, G_STRUCT_OFFSET (FridaRemoteWorkerContext, get_last_error_impl),
      0);

  gum_x86_writer_put_label (&cw, return_result);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XDI);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XSI);
  gum_x86_writer_put_pop_reg (&cw, GUM_X86_XBX);
  gum_x86_writer_put_ret (&cw);

  gum_x86_writer_flush (&cw);
  code_size = gum_x86_writer_offset (&cw);
  gum_x86_writer_clear (&cw);
#endif

  return code_size;
}

static void
frida_remote_worker_context_destroy (FridaRemoteWorkerContext * rwc, FridaInjectionDetails * details)
{
  if (rwc->entrypoint != NULL)
  {
    VirtualFreeEx (details->process_handle, rwc->entrypoint, 0, MEM_RELEASE);
    rwc->entrypoint = NULL;
  }
}

static gboolean
frida_remote_worker_context_has_resolved_all_kernel32_functions (const FridaRemoteWorkerContext * rwc)
{
  return (rwc->load_library_impl != NULL) && (rwc->get_proc_address_impl != NULL) &&
      (rwc->free_library_impl != NULL) && (rwc->virtual_free_impl != NULL);
}

static gboolean
frida_remote_worker_context_collect_kernel32_export (const GumExportDetails * details, gpointer user_data)
{
  FridaRemoteWorkerContext * rwc = user_data;

  if (details->type != GUM_EXPORT_FUNCTION)
    return TRUE;

  if (strcmp (details->name, "LoadLibraryW") == 0)
    rwc->load_library_impl = GSIZE_TO_POINTER (details->address);
  else if (strcmp (details->name, "GetProcAddress") == 0)
    rwc->get_proc_address_impl = GSIZE_TO_POINTER (details->address);
  else if (strcmp (details->name, "FreeLibrary") == 0)
    rwc->free_library_impl = GSIZE_TO_POINTER (details->address);
  else if (strcmp (details->name, "VirtualFree") == 0)
    rwc->virtual_free_impl = GSIZE_TO_POINTER (details->address);
  else if (strcmp (details->name, "GetLastError") == 0)
    rwc->get_last_error_impl = GSIZE_TO_POINTER (details->address);

  return TRUE;
}

static gboolean
frida_file_exists_and_is_readable (const WCHAR * filename)
{
  HANDLE file;

  file = CreateFileW (filename, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
    NULL, OPEN_EXISTING, 0, NULL);
  if (file == INVALID_HANDLE_VALUE)
    return FALSE;
  CloseHandle (file);

  return TRUE;
}
