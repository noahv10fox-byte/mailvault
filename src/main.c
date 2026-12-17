#include "mailvault.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc,char **argv){
    const char *maildir="/tmp/mailvault";
    int smtp=2525, imap=1143;
    const char *cert=NULL,*key=NULL;
    for(int i=1;i<argc;i++){
        if(strcmp(argv[i],"--maildir")==0) maildir=argv[++i];
        else if(strcmp(argv[i],"--port")==0) smtp=atoi(argv[++i]);
        else if(strcmp(argv[i],"--smtp-port")==0) smtp=atoi(argv[++i]);
        else if(strcmp(argv[i],"--imap-port")==0) imap=atoi(argv[++i]);
        else if(strcmp(argv[i],"--cert")==0) cert=argv[++i];
        else if(strcmp(argv[i],"--key")==0) key=argv[++i];
    }
    return mailvault_run(maildir,smtp,imap,cert,key);
}
