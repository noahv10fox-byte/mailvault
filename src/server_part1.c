#define _GNU_SOURCE
#include "mailvault.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <dirent.h>
#include <fcntl.h>
#include <time.h>

/* OpenSSL dynamic decls */
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_st SSL;
extern SSL_CTX *SSL_CTX_new(const void*);
extern const void *TLS_server_method(void);
extern void SSL_CTX_free(SSL_CTX*);
extern int SSL_CTX_use_certificate_file(SSL_CTX*,const char*,int);
extern int SSL_CTX_use_PrivateKey_file(SSL_CTX*,const char*,int);
extern SSL *SSL_new(SSL_CTX*);
extern int SSL_set_fd(SSL*,int);
extern int SSL_accept(SSL*);
extern int SSL_read(SSL*,void*,int);
extern int SSL_write(SSL*,const void*,int);
extern int SSL_shutdown(SSL*);
extern void SSL_free(SSL*);

#define SSL_FILETYPE_PEM 1

typedef struct { int fd; SSL *ssl; } conn_t;

static int conn_read(conn_t *c, void *buf, size_t n){
    if(c->ssl){
        int r=SSL_read(c->ssl,buf,(int)n);
        return r;
    }
    ssize_t r=read(c->fd,buf,n);
    return (int)r;
}
static int conn_write(conn_t *c, const void *buf, size_t n){
    if(c->ssl){
        int r=SSL_write(c->ssl,buf,(int)n);
        return r;
    }
    ssize_t r=write(c->fd,buf,n);
    return (int)r;
}
static void conn_puts(conn_t *c,const char *s){ conn_write(c,s,strlen(s)); }

static void ensure_dirs(const char *maildir){
    char p[1024];
    snprintf(p,sizeof p,"%s",maildir);
    mkdir(p,0777);
    snprintf(p,sizeof p,"%s/cur",maildir); mkdir(p,0777);
    snprintf(p,sizeof p,"%s/new",maildir); mkdir(p,0777);
    snprintf(p,sizeof p,"%s/tmp",maildir); mkdir(p,0777);
}

static int read_line(conn_t *c, char *buf, size_t cap){
    size_t i=0;
    while(i+1<cap){
        char ch;
        int r=conn_read(c,&ch,1);
        if(r<=0) return -1;
        if(ch=='\n'){ buf[i]=0; return 0; }
        if(ch!='\r') buf[i++]=ch;
    }
    buf[i]=0;
    return 0;
}

static void handle_smtp(conn_t *c,const char *maildir){
    char line[4096];
    char from[512]={0}, to[512]={0};
    char msgpath[1024];
    FILE *msg=NULL;
    int in_data=0;
    conn_puts(c,"220 mailvault ESMTP ready\r\n");
    for(;;){
        if(read_line(c,line,sizeof line)!=0) break;
        if(strncmp(line,"EHLO",4)==0 || strncmp(line,"HELO",4)==0){
            conn_puts(c,"250-mailvault\r\n250 SIZE 10485760\r\n");
        } else if(strncmp(line,"MAIL FROM:",10)==0){
            sscanf(line+10," <%511[^>]>",from); if(from[0]==0) sscanf(line+10," %511s",from);
            conn_puts(c,"250 OK\r\n");
        } else if(strncmp(line,"RCPT TO:",8)==0){
            sscanf(line+8," <%511[^>]>",to); if(to[0]==0) sscanf(line+8," %511s",to);
            conn_puts(c,"250 OK\r\n");
        } else if(strcmp(line,"DATA")==0){
            conn_puts(c,"354 End data with <CRLF>.<CRLF>\r\n");
            in_data=1;
            snprintf(msgpath,sizeof msgpath,"%s/tmp/%ld.eml",maildir,(long)time(NULL));
