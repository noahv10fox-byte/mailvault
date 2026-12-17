                    free(buf);
                }
            }
            char buf[128];
            snprintf(buf,sizeof buf,"%s OK FETCH completed\r\n",tag);
            conn_puts(c,buf);
        } else if(strcasecmp(cmd,"LIST")==0){
            conn_puts(c,"* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n");
            char buf[128];
            snprintf(buf,sizeof buf,"%s OK LIST completed\r\n",tag);
            conn_puts(c,buf);
        } else if(strcasecmp(cmd,"LOGOUT")==0){
            conn_puts(c,"* BYE mailvault\r\n");
            char buf[128];
            snprintf(buf,sizeof buf,"%s OK LOGOUT completed\r\n",tag);
            conn_puts(c,buf);
            break;
        } else {
            char buf[128];
            snprintf(buf,sizeof buf,"%s BAD unknown command\r\n",tag);
            conn_puts(c,buf);
        }
    }
}

static void serve_port(int port, const char *maildir, SSL_CTX *ctx, int is_imap){
    int srv=socket(AF_INET,SOCK_STREAM,0);
    int opt=1; setsockopt(srv,SOL_SOCKET,SO_REUSEADDR,&opt,sizeof opt);
    struct sockaddr_in addr; memset(&addr,0,sizeof addr);
    addr.sin_family=AF_INET; addr.sin_addr.s_addr=htonl(INADDR_ANY); addr.sin_port=htons(port);
    if(bind(srv,(struct sockaddr*)&addr,sizeof addr)!=0){ perror("bind"); exit(1);}
    listen(srv,16);
    for(;;){
        int fd=accept(srv,NULL,NULL);
        if(fd<0) continue;
        conn_t c; c.fd=fd; c.ssl=NULL;
        if(ctx){
            c.ssl=SSL_new(ctx);
            SSL_set_fd(c.ssl,fd);
            if(SSL_accept(c.ssl)<=0){ SSL_free(c.ssl); c.ssl=NULL; }
        }
        if(is_imap) handle_imap(&c,maildir); else handle_smtp(&c,maildir);
        if(c.ssl){ SSL_shutdown(c.ssl); SSL_free(c.ssl);}
        close(fd);
    }
}

int mailvault_run(const char *maildir, int smtp_port, int imap_port, const char *cert, const char *key){
    ensure_dirs(maildir);
    SSL_CTX *ctx=NULL;
    if(cert && key){
        ctx=SSL_CTX_new(TLS_server_method());
        SSL_CTX_use_certificate_file(ctx,cert,SSL_FILETYPE_PEM);
        SSL_CTX_use_PrivateKey_file(ctx,key,SSL_FILETYPE_PEM);
    }
    /* fork two processes: smtp and imap */
    pid_t p=fork();
    if(p==0){ serve_port(smtp_port,maildir,ctx,0); _exit(0);}
    pid_t p2=fork();
    if(p2==0){ serve_port(imap_port,maildir,ctx,1); _exit(0);}
    /* parent wait */
    for(;;) pause();
    return 0;
}