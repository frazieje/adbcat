#ifndef ADBCAT_LOG_H
#define ADBCAT_LOG_H

/** Turns the output of log_verbose() on or off. Off by default. */
void log_set_verbose(int enabled);

/** printf to stdout, only when verbose output is enabled (-v). */
void log_verbose(const char *format, ...);

#endif //ADBCAT_LOG_H
