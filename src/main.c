#include "mv_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

int mv_server_run(const mv_config_t *cfg);

static void usage(FILE *f) {
    fprintf(f,
            "mailvault %s - small SMTP/IMAP mail server with on-disk queue and STARTTLS\n"
            "\n"
            "usage:\n"
            "  mailvault serve [options]\n"
            "      --host ADDR        bind address (default 0.0.0.0)\n"
            "      --smtp PORT        SMTP port (default 2525, 0 disables)\n"
            "      --imap PORT        IMAP port (default 2143, 0 disables)\n"
            "      --data DIR         data directory (default ./mailvault-data)\n"
            "      --domain NAME      local domain (default localhost)\n"
            "      --relay HOST:PORT  outbound SMTP relay for remote recipients\n"
            "      --cert FILE        PEM certificate for STARTTLS\n"
            "      --key FILE         PEM private key for STARTTLS\n"
            "      --no-smtp-auth     do not require SMTP AUTH before MAIL FROM\n"
            "  mailvault users add DATA USER PASS\n"
            "  mailvault users check DATA USER PASS\n"
            "  mailvault queue list DATA\n"
            "  mailvault queue flush DATA [--relay HOST:PORT]\n"
            "  mailvault version\n",
            MV_VERSION);
}

static int parse_hostport(const char *s, char *host, size_t hcap, int *port) {
    const char *colon = strrchr(s, ':');
    if (!colon || colon == s) return -1;
    size_t n = (size_t)(colon - s);
    if (n >= hcap) return -1;
    memcpy(host, s, n);
    host[n] = 0;
    int p = atoi(colon + 1);
    if (p <= 0 || p > 65535) return -1;
    *port = p;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        usage(stderr);
        return 2;
    }
    if (strcmp(argv[1], "version") == 0 || strcmp(argv[1], "--version") == 0 ||
        strcmp(argv[1], "-v") == 0) {
        printf("mailvault %s\n", MV_VERSION);
        return 0;
    }
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "help") == 0) {
        usage(stdout);
        return 0;
    }
    if (strcmp(argv[1], "users") == 0) {
        if (argc < 6) {
            usage(stderr);
            return 2;
        }
        if (strcmp(argv[2], "add") == 0) {
            if (strlen(argv[5]) < 1) {
                fprintf(stderr, "mailvault: password must not be empty\n");
                return 1;
            }
            if (mv_users_add(argv[3], argv[4], argv[5]) != 0) {
                fprintf(stderr, "mailvault: cannot add user %s\n", argv[4]);
                return 1;
            }
            printf("user %s added\n", argv[4]);
            return 0;
        }
        if (strcmp(argv[2], "check") == 0) {
            if (mv_users_check(argv[3], argv[4], argv[5]) == 0) {
                printf("ok\n");
                return 0;
            }
            printf("denied\n");
            return 1;
        }
        usage(stderr);
        return 2;
    }
    if (strcmp(argv[1], "queue") == 0) {
        if (argc < 4) {
            usage(stderr);
            return 2;
        }
        if (strcmp(argv[2], "list") == 0) {
            mv_queue_list(argv[3], stdout);
            return 0;
        }
        if (strcmp(argv[2], "flush") == 0) {
            char host[256] = "";
            int port = 0;
            for (int i = 4; i < argc; i++) {
                if (strcmp(argv[i], "--relay") == 0 && i + 1 < argc) {
                    if (parse_hostport(argv[++i], host, sizeof host, &port) != 0) {
                        fprintf(stderr, "mailvault: bad relay address\n");
                        return 2;
                    }
                }
            }
            mv_queue_flush(argv[3], host, port, 1);
            return 0;
        }
        usage(stderr);
        return 2;
    }
    if (strcmp(argv[1], "serve") == 0) {
        mv_config_t cfg;
        memset(&cfg, 0, sizeof cfg);
        snprintf(cfg.host, sizeof cfg.host, "0.0.0.0");
        snprintf(cfg.datadir, sizeof cfg.datadir, "./mailvault-data");
        snprintf(cfg.domain, sizeof cfg.domain, "localhost");
        cfg.smtp_port = 2525;
        cfg.imap_port = 2143;
        cfg.smtp_auth = 1;
        for (int i = 2; i < argc; i++) {
            const char *a = argv[i];
            const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;
            if (strcmp(a, "--host") == 0 && v) {
                snprintf(cfg.host, sizeof cfg.host, "%s", v);
                i++;
            } else if (strcmp(a, "--smtp") == 0 && v) {
                cfg.smtp_port = atoi(v);
                i++;
            } else if (strcmp(a, "--imap") == 0 && v) {
                cfg.imap_port = atoi(v);
                i++;
            } else if (strcmp(a, "--data") == 0 && v) {
                snprintf(cfg.datadir, sizeof cfg.datadir, "%s", v);
                i++;
            } else if (strcmp(a, "--domain") == 0 && v) {
                snprintf(cfg.domain, sizeof cfg.domain, "%s", v);
                i++;
            } else if (strcmp(a, "--relay") == 0 && v) {
                if (parse_hostport(v, cfg.relay_host, sizeof cfg.relay_host, &cfg.relay_port) !=
                        0 ||
                    strlen(v) >= sizeof cfg.host) {
                    fprintf(stderr, "mailvault: bad relay address\n");
                    return 2;
                }
                i++;
            } else if (strcmp(a, "--cert") == 0 && v) {
                snprintf(cfg.cert, sizeof cfg.cert, "%s", v);
                i++;
            } else if (strcmp(a, "--key") == 0 && v) {
                snprintf(cfg.key, sizeof cfg.key, "%s", v);
                i++;
            } else if (strcmp(a, "--no-smtp-auth") == 0) {
                cfg.smtp_auth = 0;
            } else {
                fprintf(stderr, "mailvault: unknown option %s\n", a);
                usage(stderr);
                return 2;
            }
        }
        if (cfg.smtp_port <= 0 && cfg.imap_port <= 0) {
            fprintf(stderr, "mailvault: at least one of --smtp or --imap must be enabled\n");
            return 2;
        }
        cfg.has_tls = (cfg.cert[0] && cfg.key[0]);
        return mv_server_run(&cfg);
    }
    fprintf(stderr, "mailvault: unknown command %s\n", argv[1]);
    usage(stderr);
    return 2;
}
