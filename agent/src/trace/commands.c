#include "commands.h"

#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <stdint.h>

#include "../bootstrap/agent_internal.h"
#include "../hook/got.h"

#include "qbdi_trace.h"

static int parse_pc_list(const char *csv, unsigned long long *out, int cap, int *count_out,
                         char *err, size_t err_sz) {
    *count_out = 0;
    if (!csv || !csv[0]) return 1;
    const char *p = csv;
    while (*p) {
        while (*p == ' ' || *p == ',') p++;
        if (!*p) break;
        if (*count_out >= cap) {
            snprintf(err, err_sz, "onlyAtPcs exceeds %d entries", cap);
            return 0;
        }
        char *end = NULL;
        errno = 0;
        unsigned long long v = strtoull(p, &end, 16);
        if (errno || end == p || !v || (*end && *end != ',' && *end != ' ')) {
            snprintf(err, err_sz, "onlyAtPcs requires comma-separated nonzero hex addresses");
            return 0;
        }
        out[(*count_out)++] = v;
        p = end;
    }
    return 1;
}

static int parse_range_list(const char *csv, const char *label,
                            void *ranges_void, int *count_out,
                            char *err, size_t err_sz) {
    struct { unsigned long long lo, hi; } *ranges = ranges_void;
    *count_out = 0;
    if (!csv || !csv[0]) return 1;
    const char *p = csv;
    while (*p) {
        while (*p == ' ' || *p == ',') p++;
        if (!*p) break;
        if (*count_out >= ADH_QTRACE_MAX_PC_RANGES) {
            snprintf(err, err_sz, "%s exceeds %d entries", label, ADH_QTRACE_MAX_PC_RANGES);
            return 0;
        }
        char *dash = NULL;
        errno = 0;
        unsigned long long lo = strtoull(p, &dash, 16);
        if (errno || dash == p || *dash != '-' || !lo) {
            snprintf(err, err_sz, "%s requires comma-separated 0xlo-0xhi hex ranges", label);
            return 0;
        }
        char *end = NULL;
        errno = 0;
        unsigned long long hi = strtoull(dash + 1, &end, 16);
        if (errno || end == dash + 1 || hi <= lo || (*end && *end != ',' && *end != ' ')) {
            snprintf(err, err_sz, "%s requires valid lo < hi hex ranges", label);
            return 0;
        }
        ranges[*count_out].lo = lo;
        ranges[*count_out].hi = hi;
        (*count_out)++;
        p = end;
    }
    return 1;
}

void adh_cmd_qbdi_trace(int fd, const char *id, const char *symbol_library,
                        const char *symbol, const char *args_csv, const char *addr_hex,
                        int paged, int budget, int time_ms, int record_time_ms, int capacity,
                        int record_mem, int record_regs, unsigned long long skip_insns,
                        const char *only_pcs_csv, const char *pc_ranges_csv,
                        const char *trace_mode, const char *instrument_ranges_csv,
                        const char *trigger_mode, int force) {
    // The caller names either a library+symbol, or an absolute ADDRESS. A fixture name must never
    // be baked in here: the agent runs in arbitrary targets, so a hardcoded module/symbol is a
    // coupling bug AND a signature the target can read straight out of our own memory. The address
    // form exists because the interesting functions in a stripped, obfuscated library are not
    // exported at all (`main` in libjdg is registered through RegisterNatives, so its address only
    // comes from the static method table) — symbol-only tracing could not reach them.
    char idj[64];
    json_escape(id, idj, sizeof(idj));
    // Non-blocking control sub-triggers that do not require a target address.
    if (trigger_mode && (strcmp(trigger_mode, "status") == 0 ||
                         strcmp(trigger_mode, "poll_next_hit") == 0 ||
                         strcmp(trigger_mode, "disarm_next_hit") == 0)) {
        char body[2048] = "";
        if (strcmp(trigger_mode, "status") == 0) {
            adh_qbdi_status(body, sizeof(body));
        } else if (strcmp(trigger_mode, "poll_next_hit") == 0) {
            adh_qbdi_poll_next_hit_paged(time_ms > 0 ? time_ms : 0, body, sizeof(body));
        } else {
            adh_qbdi_disarm_next_hit_paged_ex(force, body, sizeof(body));
        }
        char msg[2304];
        snprintf(msg, sizeof(msg), "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"qbdi_trace\",%s}\n", idj, body);
        send_line(fd, msg);
        return;
    }
    void *function = NULL;
    char target_label[96] = "";
    unsigned long long addr = 0;
    if (addr_hex && addr_hex[0]) {
        char *end = NULL;
        addr = strtoull(addr_hex, &end, 0);
        if (!addr) {
            char errline[192];
            snprintf(errline, sizeof(errline),
                     "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"qbdi_trace\",\"ok\":false,"
                     "\"error\":\"addr did not parse (expected 0x…)\"}\n", idj);
            send_line(fd, errline);
            return;
        }
        function = (void *)(uintptr_t)addr;
        snprintf(target_label, sizeof(target_label), "addr:%s", addr_hex);
    } else if (symbol_library[0] && symbol[0]) {
        function = adh_resolve_sym(symbol_library, symbol);
        snprintf(target_label, sizeof(target_label), "%s!%s", symbol_library, symbol);
    } else {
        char err[224];
        snprintf(err, sizeof(err),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"qbdi_trace\","
                 "\"ok\":false,\"error\":\"qbdi_trace needs symLib+symbol or addr\"}\n",
                 idj);
        send_line(fd, err);
        return;
    }
    const char *target_symbol = target_label;
    if (!function) {
        char error[192];
        snprintf(error, sizeof(error),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"qbdi_trace\","
                 "\"ok\":false,\"error\":\"symbol not found\"}\n",
                 idj);
        send_line(fd, error);
        return;
    }

    unsigned long long args[8] = {0};
    int argc = 0;
    char arg_error[256] = "";
    if (!adh_parse_u64_csv(args_csv ? args_csv : "", args, 8, &argc, arg_error, sizeof(arg_error))) {
        char errorj[320];
        json_escape(arg_error, errorj, sizeof(errorj));
        char *error_out = malloc(520);
        if (!error_out) { send_oom(fd, idj, "qbdi_trace"); return; }
        snprintf(error_out, 520,
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"qbdi_trace\",\"ok\":false,"
                 "\"error\":\"%s\"}\n", idj, errorj);
        send_line(fd, error_out);
        free(error_out);
        return;
    }

    adh_trace_filter_t filter;
    memset(&filter, 0, sizeof(filter));
    if (!trace_mode || !trace_mode[0] || strcmp(trace_mode, "full") == 0) {
        filter.trace_mode = ADH_QTRACE_MODE_FULL;
    } else if (strcmp(trace_mode, "compact") == 0) {
        filter.trace_mode = ADH_QTRACE_MODE_COMPACT;
    } else if (strcmp(trace_mode, "edge") == 0) {
        filter.trace_mode = ADH_QTRACE_MODE_EDGE;
    } else if (strcmp(trace_mode, "heatmap") == 0) {
        filter.trace_mode = ADH_QTRACE_MODE_HEATMAP;
    } else {
        char errline[256];
        snprintf(errline, sizeof(errline),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"qbdi_trace\",\"ok\":false,"
                 "\"error\":\"mode must be full|compact|edge|heatmap\"}\n", idj);
        send_line(fd, errline);
        return;
    }
    filter.record_mem = record_mem ? 1 : 0;
    filter.record_regs = record_regs ? 1 : 0;
    filter.skip_insns = skip_insns;
    char filter_err[256] = "";
    if (!parse_pc_list(only_pcs_csv, filter.only_pcs, ADH_QTRACE_MAX_ONLY_PCS, &filter.only_pc_count,
                       filter_err, sizeof(filter_err)) ||
        !parse_range_list(pc_ranges_csv, "pcRanges", filter.pc_ranges, &filter.pc_range_count,
                          filter_err, sizeof(filter_err)) ||
        !parse_range_list(instrument_ranges_csv, "instrumentRanges", filter.instrument_ranges,
                          &filter.instrument_range_count, filter_err, sizeof(filter_err))) {
        char errorj[320];
        json_escape(filter_err, errorj, sizeof(errorj));
        char errline[512];
        snprintf(errline, sizeof(errline),
                 "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"qbdi_trace\",\"ok\":false,\"error\":\"%s\"}\n",
                 idj, errorj);
        send_line(fd, errline);
        return;
    }

    char *trace = malloc(1 << 18);
    if (!trace) {
        send_oom(fd, idj, "qbdi_trace");
        return;
    }
    char *message = malloc((1 << 18) + 128);
    if (!message) {
        free(trace);
        send_oom(fd, idj, "qbdi_trace");
        return;
    }
    trace[0] = 0;
    if (paged && trigger_mode && strcmp(trigger_mode, "arm_next_hit") == 0) {
        adh_qbdi_arm_next_hit_paged((uint64_t)(uintptr_t)function, budget,
                                    record_time_ms > 0 ? record_time_ms : time_ms,
                                    capacity, &filter, trace, (1 << 18) - 64);
    } else if (paged && trigger_mode && strcmp(trigger_mode, "next_hit") == 0) {
        adh_qbdi_trace_next_hit_paged((uint64_t)(uintptr_t)function, budget, time_ms, record_time_ms,
                                      capacity, &filter, trace, (1 << 18) - 64);
    } else if (paged) {
        adh_qbdi_trace_paged_ex(function, args, argc, budget, time_ms, capacity, &filter, trace, (1 << 18) - 64);
    } else {
        adh_qbdi_trace(function, args, argc, trace, (1 << 18) - 64);
    }
    snprintf(message, (1 << 18) + 128,
             "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"qbdi_trace\",%s}\n",
             idj, trace);
    send_line(fd, message);
    free(message);
    free(trace);
    LOGI("qbdi_trace %s -> done", target_symbol);
}

void adh_cmd_qbdi_read(int fd, const char *id, unsigned long long trace_id, int offset, int limit, int release,
                       const char *format) {
    char idj[64]; json_escape(id, idj, sizeof(idj));
    int bin = (format && strcmp(format, "bin") == 0) ? 1 : 0;
    char *body = malloc(60000), *message = malloc(60512);
    if (!body || !message) { free(body); free(message); send_oom(fd, idj, "qbdi_read"); return; }
    adh_qbdi_read_ex(trace_id, offset, limit, release, bin, body, 60000);
    snprintf(message, 60512, "{\"t\":\"cmdResult\",\"id\":\"%s\",\"op\":\"qbdi_read\",%s}\n", idj, body);
    send_line(fd, message); free(message); free(body);
}
