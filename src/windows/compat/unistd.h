// SPDX-License-Identifier: Apache-2.0
// Minimal POSIX shim so the shared upstream sources build with MSVC.
// Never include <windows.h> here: its macros (ERROR, min, max...) clash with btop names.

#pragma once

#include <io.h>
#include <process.h>
#include <signal.h>

using pid_t = int;
using uid_t = unsigned int;

inline constexpr int STDIN_FILENO = 0;
inline constexpr int STDOUT_FILENO = 1;
inline constexpr int STDERR_FILENO = 2;
inline constexpr int R_OK = 4;

//? Linux numbers, only the ones kill() below can emulate (SIGTERM comes from <signal.h>)
#define SIGKILL 9
#define SIGCONT 18
#define SIGSTOP 19

//? No SUID on Windows
inline uid_t getuid() { return 0; }
inline uid_t geteuid() { return 0; }
inline int seteuid(uid_t) { return 0; }

//* Emulates SIGTERM, SIGKILL, SIGSTOP and SIGCONT, sets errno to EINVAL, EPERM or ESRCH on failure
int kill(pid_t pid, int sig);
