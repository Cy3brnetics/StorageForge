/* The proxy's entrypoint: starts nginx (its arguments are this program's), and every 30 seconds looks at the web certificate; when
 * the tls-signer service has replaced it, nginx is told to reload (SIGHUP to its master), so a reissued certificate is served without
 * a restart. The proxy image has no shell, so this is a small program and not a script.
 *
 * It is PID 1: it passes the signals a container gets (SIGQUIT is the image's STOPSIGNAL, SIGTERM, SIGINT, SIGHUP) on to nginx,
 * reaps every child, and exits as nginx did.
 *
 *   storageforge-proxy /usr/bin/nginx -e /dev/stderr -g "daemon off;" [-c ...]
 * SF_PROXY_WATCH (default /run/secrets/tls_cert) and SF_PROXY_WATCH_SECONDS (default 30) change what it looks at and how often. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct seen { int ok; dev_t dev; ino_t ino; off_t size; struct timespec mtime, ctime; };

static struct seen look(const char *path) {
    struct seen s;
    struct stat st;
    memset(&s, 0, sizeof s);
    if (stat(path, &st) == 0) {
        s.ok = 1; s.dev = st.st_dev; s.ino = st.st_ino; s.size = st.st_size; s.mtime = st.st_mtim; s.ctime = st.st_ctim;
    }
    return s;
}

static int differs(const struct seen *a, const struct seen *b) {
    return a->ok != b->ok || a->dev != b->dev || a->ino != b->ino || a->size != b->size
        || a->mtime.tv_sec != b->mtime.tv_sec || a->mtime.tv_nsec != b->mtime.tv_nsec
        || a->ctime.tv_sec != b->ctime.tv_sec || a->ctime.tv_nsec != b->ctime.tv_nsec;
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s /usr/bin/nginx [arguments]\n", argv[0]);
        return 64;
    }
    const char *path = getenv("SF_PROXY_WATCH");
    if (!path || !*path) path = "/run/secrets/tls_cert";
    const char *every_s = getenv("SF_PROXY_WATCH_SECONDS");
    long every = every_s ? strtol(every_s, NULL, 10) : 30;
    if (every < 1 || every > 86400) every = 30;

    sigset_t set, old;
    sigemptyset(&set);
    int passed[] = {SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2, SIGWINCH};
    for (size_t i = 0; i < sizeof passed / sizeof passed[0]; i++) sigaddset(&set, passed[i]);
    sigaddset(&set, SIGCHLD);
    sigprocmask(SIG_BLOCK, &set, &old);

    struct seen last = look(path);
    pid_t nginx = fork();
    if (nginx < 0) { perror("fork"); return 70; }
    if (nginx == 0) {
        sigprocmask(SIG_SETMASK, &old, NULL);
        execv(argv[1], argv + 1);
        perror(argv[1]);
        _exit(127);
    }

    double next = now() + every;
    for (;;) {
        double left = next - now();
        if (left < 0) left = 0;
        struct timespec wait = {(time_t)left, (long)((left - (time_t)left) * 1e9)};
        siginfo_t info;
        int sig = sigtimedwait(&set, &info, &wait);
        if (sig == SIGCHLD) {
            int status;
            pid_t pid;
            while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
                if (pid == nginx) {
                    if (WIFEXITED(status)) return WEXITSTATUS(status);
                    return 128 + WTERMSIG(status);
                }
            }
        } else if (sig > 0) {
            kill(nginx, sig);
        } else if (errno != EAGAIN && errno != EINTR) {
            perror("sigtimedwait");
        }
        if (now() >= next) {
            struct seen cur = look(path);
            if (cur.ok && differs(&cur, &last)) {
                fprintf(stderr, "storageforge-proxy: %s changed: nginx reloads\n", path);
                kill(nginx, SIGHUP);
            }
            if (cur.ok) last = cur;
            next = now() + every;
        }
    }
}
