#ifndef ADBCAT_LOG_H
#define ADBCAT_LOG_H

#if defined(__MINGW_PRINTF_FORMAT)
/* MinGW can target two C runtimes with different printf dialects */
#define PRINTF_LIKE(format_index, first_arg) \
    __attribute__((format(__MINGW_PRINTF_FORMAT, format_index, first_arg)))
#elif defined(__GNUC__) || defined(__clang__)
#define PRINTF_LIKE(format_index, first_arg) __attribute__((format(printf, format_index, first_arg)))
#else
#define PRINTF_LIKE(format_index, first_arg)
#endif

/** Turns the output of log_verbose() on or off. Off by default. */
void log_set_verbose(int enabled);

/** printf to stdout, only when verbose output is enabled (-v). */
void log_verbose(const char *format, ...) PRINTF_LIKE(1, 2);

#endif //ADBCAT_LOG_H
