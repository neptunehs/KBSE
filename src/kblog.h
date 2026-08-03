// kblog.h — Simple file logger for KBSE
#pragma once
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>

inline void KBLog(const char* fmt, ...) {
    static char buf[4096];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    SYSTEMTIME st;
    GetLocalTime(&st);

    FILE* f = fopen("kbse.log", "a");
    if (!f) f = fopen("kbse.log", "w");
    if (f) {
        fprintf(f, "[%02u:%02u:%02u.%03u][KBSE] %s\n",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, buf);
        fclose(f);
    }
}
