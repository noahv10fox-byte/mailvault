#include "mv_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

int mv_listen(const char *host, int port) {
    char portstr[16];
    snprintf(portstr, sizeof portstr, "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    if (getaddrinfo(host && *host ? host : NULL, portstr, &hints, &res) != 0 || !res) return -1;
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 64) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static void handle_client(int fd, int is_smtp, const mv_config_t *cfg) {
    signal(SIGPIPE, SIG_IGN);
    alarm(120);
    conn_t c;
    memset(&c, 0, sizeof c);
    c.fd = fd;
    if (is_smtp) smtp_session(&c, cfg);
    else imap_session(&c, cfg);
    conn_close(&c);
}

int mv_server_run(const mv_config_t *cfg) {
    int smtp_fd = -1, imap_fd = -1;
    if (cfg->smtp_port > 0) {
        smtp_fd = mv_listen(cfg->host, cfg->smtp_port);
        if (smtp_fd < 0) {
            fprintf(stderr, "mailvault: cannot listen for SMTP on %s:%d\n", cfg->host,
                    cfg->smtp_port);
            return 1;
        }
    }
    if (cfg->imap_port > 0) {
        imap_fd = mv_listen(cfg->host, cfg->imap_port);
        if (imap_fd < 0) {
            fprintf(stderr, "mailvault: cannot listen for IMAP on %s:%d\n", cfg->host,
                    cfg->imap_port);
            if (smtp_fd >= 0) close(smtp_fd);
            return 1;
        }
    }
    signal(SIGCHLD, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    if (mv_mkdir_p(cfg->datadir) != 0) {
        fprintf(stderr, "mailvault: cannot create data directory %s\n", cfg->datadir);
        return 1;
    }
    printf("mailvault %s\n", MV_VERSION);
    if (smtp_fd >= 0) printf("smtp listening on %s:%d\n", cfg->host, cfg->smtp_port);
    if (imap_fd >= 0) printf("imap listening on %s:%d\n", cfg->host, cfg->imap_port);
    if (cfg->has_tls) printf("tls enabled (STARTTLS)\n");
    fflush(stdout);

    time_t last_flush = time(NULL);
    for (;;) {
        struct pollfd pfds[2];
        int n = 0;
        if (smtp_fd >= 0) {
            pfds[n].fd = smtp_fd;
            pfds[n].events = POLLIN;
            pfds[n].revents = 0;
            n++;
        }
        if (imap_fd >= 0) {
            pfds[n].fd = imap_fd;
            pfds[n].events = POLLIN;
            pfds[n].revents = 0;
            n++;
        }
        int pr = poll(pfds, (nfds_t)n, 1000);
        if (pr < 0 && errno == EINTR) continue;
        if (pr > 0) {
            for (int i = 0; i < n; i++) {
                if (!(pfds[i].revents & POLLIN)) continue;
                int is_smtp = (pfds[i].fd == smtp_fd);
                int cfd = accept(pfds[i].fd, NULL, NULL);
                if (cfd < 0) continue;
                pid_t pid = fork();
                if (pid == 0) {
                    if (smtp_fd >= 0) close(smtp_fd);
                    if (imap_fd >= 0) close(imap_fd);
                    handle_client(cfd, is_smtp, cfg);
                    close(cfd);
                    _exit(0);
                }
                close(cfd);
            }
        }
        if (cfg->relay_host[0] && time(NULL) - last_flush >= 5) {
            last_flush = time(NULL);
            mv_queue_flush(cfg->datadir, cfg->relay_host, cfg->relay_port, 0);
        }
    }
    return 0;
}
