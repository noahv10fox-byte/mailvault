            msg=fopen(msgpath,"w");
            /* read until lone dot */
            for(;;){
                if(read_line(c,line,sizeof line)!=0) break;
                if(strcmp(line,".")==0) break;
                if(msg) fprintf(msg,"%s\r\n",line);
            }
            if(msg){ fclose(msg); msg=NULL;
                /* move to new */
                char newp[1024];
                snprintf(newp,sizeof newp,"%s/new/%ld.eml",maildir,(long)time(NULL));
                rename(msgpath,newp);
            }
            conn_puts(c,"250 OK queued\r\n");
            in_data=0;
        } else if(strncmp(line,"QUIT",4)==0){
            conn_puts(c,"221 Bye\r\n");
            break;
        } else if(strncmp(line,"STARTTLS",8)==0){
            conn_puts(c,"454 TLS not available on this port\r\n");
        } else {
            conn_puts(c,"500 unrecognized\r\n");
        }
    }
}

static void handle_imap(conn_t *c,const char *maildir){
    char line[4096];
    conn_puts(c,"* OK mailvault IMAP ready\r\n");
    for(;;){
        if(read_line(c,line,sizeof line)!=0) break;
        /* parse tag */
        char tag[64]={0}, cmd[64]={0};
        sscanf(line,"%63s %63s",tag,cmd);
        if(strcasecmp(cmd,"LOGIN")==0){
            conn_puts(c,"+OK logged in\r\n"? "": ""); /* placeholder */
        }
        /* We'll respond generically */
        if(strcasecmp(cmd,"LOGIN")==0){
            char buf[128];
            snprintf(buf,sizeof buf,"%s OK LOGIN completed\r\n",tag);
            conn_puts(c,buf);
        } else if(strcasecmp(cmd,"SELECT")==0){
            /* count messages */
            char dpath[1024];
            snprintf(dpath,sizeof dpath,"%s/new",maildir);
            DIR *d=opendir(dpath);
            int count=0;
            if(d){ struct dirent *de; while((de=readdir(d))) if(de->d_name[0]!='.') count++; closedir(d);}
            char buf[256];
            snprintf(buf,sizeof buf,"* %d EXISTS\r\n",count);
            conn_puts(c,buf);
            snprintf(buf,sizeof buf,"%s OK [READ-WRITE] SELECT completed\r\n",tag);
            conn_puts(c,buf);
        } else if(strcasecmp(cmd,"FETCH")==0){
            /* find first message */
            char dpath[1024];
            snprintf(dpath,sizeof dpath,"%s/new",maildir);
            DIR *d=opendir(dpath);
            char file[1024]={0};
            if(d){ struct dirent *de; while((de=readdir(d))) if(de->d_name[0]!='.'){ snprintf(file,sizeof file,"%s/%s",dpath,de->d_name); break;} closedir(d);}
            if(file[0]){
                /* read file */
                FILE *f=fopen(file,"rb");
                if(f){
                    fseek(f,0,SEEK_END); long sz=ftell(f); fseek(f,0,SEEK_SET);
                    char *buf=malloc(sz+1);
                    fread(buf,1,sz,f); buf[sz]=0; fclose(f);
                    char hdr[128];
                    snprintf(hdr,sizeof hdr,"* 1 FETCH (BODY[] {%ld}\r\n",sz);
                    conn_puts(c,hdr);
                    conn_write(c,buf,sz);
                    conn_puts(c,"\r\n)\r\n");
