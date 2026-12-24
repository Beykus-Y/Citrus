#ifndef CITRUS_SDK_H
#define CITRUS_SDK_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Stable C ABI v1 (cdecl, UTF-8, no Go-specific types).
 * One process-wide core. Thread-safe operations are serialized by the core.
 * The application must keep the loaded library for the lifetime of the process.
 * Call citrus_stop before application exit; do not hot-unload the Go runtime.
 *
 * Inputs are NUL-terminated UTF-8 strings, borrowed for the duration of a call.
 * On success return 0; on error return a nonzero Citrus status. err may be NULL;
 * otherwise *err is a newly allocated error string on failure or NULL on success.
 * All query functions require a separate non-NULL result address, initialize
 * *out to NULL, and return a library-allocated string on success.
 * Free each returned string with citrus_free_string, not the host allocator.
 * Callers own output pointer storage; do not reuse an occupied pointer without
 * freeing its previous value, or alias it with another concurrent call.
 * Errors/logs can contain configuration or endpoint details: handle privately.
 */
enum citrus_status {
    CITRUS_OK = 0,
    CITRUS_CORE_ERROR = 1,
    CITRUS_INVALID_ARGUMENT = 2,
    CITRUS_INTERNAL_ERROR = 3
};

int32_t citrus_abi_version(void);
void citrus_free_string(char *value);
int32_t citrus_version(char **out, char **err);
int32_t citrus_state(char **out, char **err);
int32_t citrus_initialize(const char *home, char **err);
int32_t citrus_validate_config(const char *yaml, char **err);
/* tun_fd = -1 for no externally supplied descriptor. A nonnegative descriptor
 * is only meaningful on platforms supporting external TUN descriptors; the
 * caller owns the original descriptor. It is not a Windows HANDLE. */
int32_t citrus_start(const char *yaml, int32_t tun_fd, char **err);
int32_t citrus_restart(const char *yaml, int32_t tun_fd, char **err);
int32_t citrus_update_config(const char *yaml, char **err);
int32_t citrus_stop(char **err);
/* Notify the core after system network changes. */
int32_t citrus_reset_network(char **err);

/* UTF-8 JSON snapshots; JSON schema follows the corresponding core data. */
int32_t citrus_proxies(char **out, char **err);
int32_t citrus_rules(char **out, char **err);
int32_t citrus_connections(char **out, char **err);
int32_t citrus_traffic(char **out, char **err);
int32_t citrus_logs(char **out, char **err);
int32_t citrus_select_proxy(const char *group, const char *proxy, char **err);
int32_t citrus_set_mode(const char *mode, char **err);
int32_t citrus_close_connection(const char *id, char **err);

/* Dispatch controller handlers in process; no controller socket is created.
 * body may be NULL for an empty request. Non-2xx controller statuses return
 * CITRUS_CORE_ERROR. Streaming paths are opened separately. */
int32_t citrus_control(const char *method, const char *path, const char *body, char **out, char **err);
/* Native newline-delimited JSON from /logs, /traffic or /events.
 * next may block; an empty output string means end-of-stream. Close the handle
 * even after EOF. close is idempotent and can interrupt a pending next. */
int32_t citrus_control_stream_open(const char *path, uint64_t *stream, char **err);
int32_t citrus_control_stream_next(uint64_t stream, char **out, char **err);
void citrus_control_stream_close(uint64_t stream);

#ifdef __cplusplus
}
#endif
#endif
