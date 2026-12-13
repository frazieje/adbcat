#include <stdio.h>
#include <stdarg.h>
#include "log.h"

static int verbose_enabled = 0;

void log_set_verbose(int enabled) {
    verbose_enabled = enabled;
}

void log_verbose(const char *format, ...) {
    if (!verbose_enabled) {
        return;
    }
    va_list args;
    va_start(args, format);
    vfprintf(stdout, format, args);
    va_end(args);
    fflush(stdout);
}
