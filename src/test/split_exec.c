/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util_internal.h"

/* See preload_interface.h */
#define SYSCALLBUF_ENABLED_ENV_VAR "_RR_USE_SYSCALLBUF"

#define INNER_ARGV0 "split_exec-argv0"
#define TO_INNER_FD 10
#define FROM_INNER_FD 11
#define CLOEXEC_FD 12
#define INNER_EXIT_CODE 37

static long split_exec(const char* path, char* const argv[],
                       char* const envp[], long arg4) {
  return syscall(SYS_rrcall_split_exec, path, argv, envp, arg4, (long)0,
                 (long)0);
}

static int syscallbuf_enabled(void) {
  return getenv(SYSCALLBUF_ENABLED_ENV_VAR) != NULL;
}

/* Runs in the recording split off from the outer one. */
static int inner(char* argv[]) {
  char buf[PATH_MAX];
  const char* cwd_suffix = "/split_exec_cwd";
  mode_t mask;
  char c;
  const char* outer_syscallbuf = getenv("SPLIT_EXEC_SYSCALLBUF");
  const char* pgid = getenv("SPLIT_EXEC_PGID");

  test_assert(running_under_rr());
  test_assert(strcmp(argv[0], INNER_ARGV0) == 0);
  /* Recorded with the same options as the outer recording */
  test_assert(outer_syscallbuf != NULL);
  test_assert(atoi(outer_syscallbuf) == syscallbuf_enabled());

  /* The state that execve() preserves */
  test_assert(getcwd(buf, sizeof(buf)) != NULL);
  test_assert(strlen(buf) >= strlen(cwd_suffix) &&
              strcmp(buf + strlen(buf) - strlen(cwd_suffix), cwd_suffix) == 0);
  mask = umask(0);
  test_assert(mask == 027);
  test_assert(fcntl(CLOEXEC_FD, F_GETFD) == -1 && errno == EBADF);
  test_assert(fcntl(TO_INNER_FD, F_GETFD) == 0);
  test_assert(pgid != NULL && atoi(pgid) == getpgrp());

  /* Talk to the parent, which runs at the same time in the outer recording. */
  test_assert(1 == write(FROM_INNER_FD, "a", 1));
  test_assert(1 == read(TO_INNER_FD, &c, 1) && c == 'b');

  atomic_puts("INNER-SUCCESS");
  return INNER_EXIT_CODE;
}

static void* block_thread(void* p) {
  char c;
  test_assert(1 == read(*(int*)p, &c, 1));
  return NULL;
}

static void check_fails(const char* path, char* const argv[], long arg4,
                        int err) {
  long ret = split_exec(path, argv, environ, arg4);
  test_assert(ret == -1 && errno == err);
  test_assert(running_under_rr());
}

int main(int argc, char* argv[]) {
  char* inner_argv[] = { INNER_ARGV0, "--inner", NULL };
  char** bad_argv;
  int to_inner[2];
  int from_inner[2];
  int thread_pipe[2];
  pthread_t thread;
  pid_t child;
  int status;
  char c;

  if (argc > 1 && strcmp(argv[1], "--inner") == 0) {
    return inner(argv);
  }

  if (!running_under_rr()) {
    test_assert(split_exec("/proc/self/exe", inner_argv, environ, 0) == -1 &&
                errno == ENOSYS);
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }

  /* Failures leave us in this recording. */
  check_fails("/nonexistent/split_exec", inner_argv, 0, ENOENT);
  check_fails("/", inner_argv, 0, EACCES);
  check_fails("/proc/self/exe", inner_argv, 1, EINVAL);
  /* rr can read PROT_NONE memory, so use memory that isn't mapped at all. */
  bad_argv = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  test_assert(bad_argv != MAP_FAILED);
  test_assert(0 == munmap(bad_argv, 4096));
  check_fails("/proc/self/exe", bad_argv, 0, EFAULT);
  test_assert(0 == pipe(thread_pipe));
  test_assert(0 ==
              pthread_create(&thread, NULL, block_thread, &thread_pipe[0]));
  check_fails("/proc/self/exe", inner_argv, 0, EINVAL);
  test_assert(1 == write(thread_pipe[1], "x", 1));
  test_assert(0 == pthread_join(thread, NULL));

  test_assert(0 == pipe(to_inner));
  test_assert(0 == pipe(from_inner));
  test_assert(0 == mkdir("split_exec_cwd", 0700));
  child = fork();
  if (!child) {
    char syscallbuf_var[100];
    char pgid_var[100];
    char** envp;
    size_t n = 0;
    size_t i;

    test_assert(TO_INNER_FD == dup2(to_inner[0], TO_INNER_FD));
    test_assert(FROM_INNER_FD == dup2(from_inner[1], FROM_INNER_FD));
    test_assert(CLOEXEC_FD == dup3(from_inner[1], CLOEXEC_FD, O_CLOEXEC));
    test_assert(0 == chdir("split_exec_cwd"));
    umask(027);
    test_assert(0 == setpgid(0, 0));

    sprintf(syscallbuf_var, "SPLIT_EXEC_SYSCALLBUF=%d", syscallbuf_enabled());
    sprintf(pgid_var, "SPLIT_EXEC_PGID=%d", getpgrp());
    while (environ[n]) {
      ++n;
    }
    envp = malloc((n + 3) * sizeof(char*));
    for (i = 0; i < n; ++i) {
      envp[i] = environ[i];
    }
    envp[n] = syscallbuf_var;
    envp[n + 1] = pgid_var;
    envp[n + 2] = NULL;

    split_exec("/proc/self/exe", inner_argv, envp, 0);
    test_assert(0 && "rrcall_split_exec failed");
  }

  test_assert(1 == read(from_inner[0], &c, 1) && c == 'a');
  test_assert(1 == write(to_inner[1], "b", 1));
  test_assert(child == waitpid(child, &status, 0));
  test_assert(WIFEXITED(status) && WEXITSTATUS(status) == INNER_EXIT_CODE);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
