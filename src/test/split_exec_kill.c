/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util_internal.h"

#define READY_FD 10

/* SIGKILLing a process that split itself off into a recording of its own
   kills the program running in that recording. */
int main(int argc, char* argv[]) {
  int ready[2];
  pid_t child;
  int status;
  char c;

  if (argc > 1 && strcmp(argv[1], "--inner") == 0) {
    test_assert(1 == write(READY_FD, "r", 1));
    while (1) {
      pause();
    }
  }

  test_assert(0 == pipe(ready));
  child = fork();
  if (!child) {
    char* inner_argv[] = { argv[0], "--inner", NULL };
    test_assert(READY_FD == dup2(ready[1], READY_FD));
    syscall(SYS_rrcall_split_exec, "/proc/self/exe", inner_argv, environ,
            (long)0, (long)0, (long)0);
    /* Without rr */
    execve("/proc/self/exe", inner_argv, environ);
    test_assert(0 && "exec failed");
  }

  test_assert(0 == close(ready[1]));
  test_assert(1 == read(ready[0], &c, 1) && c == 'r');
  test_assert(0 == kill(child, SIGKILL));
  test_assert(child == waitpid(child, &status, 0));
  test_assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
