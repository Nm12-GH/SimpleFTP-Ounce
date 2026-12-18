#include <stdio.h>
#include <time.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <string.h>
#include <strings.h>
#include <stdarg.h>
#include <errno.h>
#include <pthread.h>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <direct.h>
typedef SOCKET Sock;
#define INVALID INVALID_SOCKET
#define ROOT "share"
#define make_dir(p) _mkdir(p)
#define fseeko _fseeki64
#define stat _stat64
#define date_ok(t,r) (gmtime_s((r),(t))==0)
#else
#include <switch.h>
#define date_ok(t,r) (gmtime_r(t,r)!=NULL)
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/tcp.h>
#include <fcntl.h>
typedef int Sock;
#define INVALID (-1)
#define closesocket close
#define ROOT "sdmc:"
#define make_dir(p) mkdir(p,0777)
#endif

#define PORT 5000
#define CAP 768
#define BLOCK (512*1024)
#define CLIENTS 4
static atomic_bool stop;
static uint32_t address, mask;
static pthread_mutex_t publish_lock = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    pthread_t thread;
    bool started;
    atomic_bool done;
    Sock control, passive;
    uint32_t peer;
    char cwd[CAP];
    int64_t restart;
    bool user, logged;
} Session;
static Session slots[CLIENTS];

static void drop(Sock *s) {
    if (*s != INVALID) closesocket(*s);
    *s = INVALID;
}

static void tune(Sock s) {
#ifdef _WIN32
    DWORD timeout = 4000;
#else
    struct timeval timeout = {4,0};
#endif
    setsockopt(s,SOL_SOCKET,SO_SNDTIMEO,(const void*)&timeout,sizeof(timeout));
    setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,(const void*)&timeout,sizeof(timeout));
    int yes = 1;
    setsockopt(s,IPPROTO_TCP,TCP_NODELAY,(const void*)&yes,sizeof(yes));
}

static Sock listener(unsigned port) {
    Sock s = socket(AF_INET,SOCK_STREAM,0);
    if (s == INVALID) return s;
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = address;
    a.sin_port = htons(port);
#ifndef _WIN32
    int yes = 1;
    setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&yes,sizeof(yes));
#endif
    if (bind(s,(struct sockaddr*)&a,sizeof(a)) || listen(s,CLIENTS)) drop(&s);
    return s;
}

static int ready(Sock s, int ms) {
    fd_set set;
    FD_ZERO(&set);
    FD_SET(s,&set);
    struct timeval tv = {ms/1000,(ms%1000)*1000};
    return select((int)s+1,&set,NULL,NULL,&tv);
}

static bool write_all(Sock s,const char *p,size_t n) {
    while (n && !stop) {
        int sent = send(s,p,(int)n,0);
        if (sent <= 0) return false;
        p += sent;
        n -= sent;
    }
    return !n;
}

static bool reply(Sock s,const char *fmt,...) {
    char line[2048];
    va_list ap;
    va_start(ap,fmt);
    int n = vsnprintf(line,sizeof(line)-2,fmt,ap);
    va_end(ap);
    if (n < 0 || n >= (int)sizeof(line)-2) return false;
    line[n++] = 13;
    line[n++] = 10;
    return write_all(s,line,n);
}

// Resolve FTP components before adding the device prefix. FAT has no symlinks.
static bool resolve(const char *cwd,const char *arg,char *out) {
    strcpy(out,*arg=='/' ? "/" : cwd);
    while (*arg) {
        if (*arg=='/') { arg++; continue; }
        size_t n = strcspn(arg,"/");
        if (n==1 && *arg=='.') { arg++; continue; }
        if (n==2 && !strncmp(arg,"..",2)) {
            if (!strcmp(out,"/")) return false;
            char *last = strrchr(out,'/');
            if (last==out) out[1]=0;
            else *last=0;
        } else {
            if (n>255 || arg[n-1]=='.' || arg[n-1]==' ' ||
                !strncasecmp(arg,".simpleftp-",11)) return false;
            for (size_t i=0;i<n;i++)
                if ((unsigned char)arg[i]<32 || strchr("\\:*?\"<>|",arg[i])) return false;
            size_t len = strlen(out);
            if (len+1+n>=CAP) return false;
            if (len>1) out[len++]='/';
            memcpy(out+len,arg,n);
            out[len+n]=0;
        }
        arg+=n;
    }
    return true;
}

// WinSCP switches the whole listing to a legacy code page on one bad name.
static bool valid_utf8(const char *name) {
    const unsigned char *p=(const unsigned char*)name;
    while (*p) {
        unsigned b=*p++;
        if (b<128) continue;
        if (b<0xc2 || b>0xf4) return false;
        if ((b==0xe0 && *p<0xa0) || (b==0xed && *p>=0xa0) ||
            (b==0xf0 && *p<0x90) || (b==0xf4 && *p>=0x90)) return false;
        int count=b<0xe0 ? 1 : b<0xf0 ? 2 : 3;
        while (count--) if ((*p++ & 0xc0)!=0x80) return false;
    }
    return true;
}

static bool modified(const char *path,const struct stat *st,struct tm *out) {
    time_t when=st->st_mtime;
#ifndef _WIN32
    if (when<=0) {
        FsFileSystem *sd=fsdevGetDeviceFileSystem("sdmc");
        FsTimeStampRaw ts={0};
        if (sd && R_SUCCEEDED(fsFsGetFileTimeStampRaw(sd,path+strlen(ROOT),&ts))
            && ts.is_valid) when=(time_t)ts.modified;
    }
#else
    (void)path;
#endif
    return when>0 && date_ok(&when,out);
}

// FAT has no POSIX owners. Report the permissions of the FTP identity.
static bool facts(Sock s,const char *path,const char *name,const struct stat *st,bool single) {
    bool dir=S_ISDIR(st->st_mode);
    char date[32]="",size[40]="";
    struct tm t;
    if (modified(path,st,&t)) strftime(date,sizeof(date),"modify=%Y%m%d%H%M%S;",&t);
    if (!dir) snprintf(size,sizeof(size),"size=%lld;",(long long)st->st_size);
    return reply(s,"%stype=%s;%s%sperm=%s;UNIX.mode=%s;UNIX.owner=ftp;UNIX.group=ftp; %s%s",
        single?"250-Entry\r\n ":"",dir?"dir":"file",size,date,
        dir?"celm":"rw",dir?"0755":"0644",name,single?"\r\n250 End":"");
}

static bool listing(Sock data,const char *path,bool names,bool machine) {
    DIR *dir = opendir(path);
    if (!dir) return false;
    bool ok = true;
    struct dirent *entry;
    while (!stop && (entry=readdir(dir))) {
        const char *name = entry->d_name;
        if (!strcmp(name,".") || !strcmp(name,"..") || !strncasecmp(name,".simpleftp-",11)
            || !valid_utf8(name) || strpbrk(name,"\r\n")) continue;
        if (names) ok=reply(data,"%s",name);
        else {
            char child[1200];
            struct stat st;
            int size=snprintf(child,sizeof(child),"%s%s%s",path,
                              path[strlen(path)-1]=='/'?"":"/",name);
            if (size<0 || size>=(int)sizeof(child) || stat(child,&st)) continue;
            bool folder=S_ISDIR(st.st_mode);
            if (machine) ok=facts(data,child,name,&st,false);
            else {
                char date[40]="??? ?? ????";
                struct tm t;
                if (modified(child,&st,&t)) {
                    time_t now=time(NULL);
                    struct tm today;
                    bool recent=date_ok(&now,&today) && today.tm_year==t.tm_year;
                    strftime(date,sizeof(date),recent?"%b %d %H:%M":"%b %d %Y",&t);
                }
                ok=reply(data,"%s 1 ftp ftp %lld %s %s",
                    folder?"drwxr-xr-x":"-rw-r--r--",(long long)st.st_size,date,name);
            }
        }
        if (!ok) break;
    }
    closedir(dir);
    return ok && !stop;
}

static bool transfer(Session *c,Sock data,const char *path,bool upload,int64_t offset) {
    char tmp[96];
    unsigned nonce=(unsigned)time(NULL);
    snprintf(tmp,sizeof(tmp),ROOT "/.simpleftp-%u-%d.part",nonce,(int)(c-slots));
    char *buf=malloc(BLOCK);
    if (!buf) return false;
    FILE *f;
#ifdef _WIN32
    f=upload ? fopen(tmp,"wbx") : fopen(path,"rb");
#else
    if (upload) {
        int fd=open(tmp,O_WRONLY|O_CREAT|O_EXCL,0666);
        f=fd<0 ? NULL : fdopen(fd,"wb");
        if (!f && fd>=0) { close(fd); remove(tmp); }
    } else f=fopen(path,"rb");
#endif
    if (!f) { free(buf); return false; }
    setvbuf(f,NULL,_IONBF,0);
    size_t used=0;
    bool ok=!offset || !fseeko(f,offset,SEEK_SET);
    while (ok && !stop) {
        if (upload) {
            // Coalesce short network reads into large sequential SD writes.
            int n=recv(data,buf+used,(int)(BLOCK-used),0);
            if (n<0) { ok=false; break; }
            used+=(size_t)n;
            if (used==BLOCK || !n) {
                if (used) ok=fwrite(buf,1,used,f)==used;
                used=0;
            }
            if (!n) break;
        } else {
            size_t n=fread(buf,1,BLOCK,f);
            if (n) ok=write_all(data,buf,n);
            if (n<BLOCK) { ok=ok && feof(f) && !ferror(f); break; }
        }
    }
    ok=!fclose(f) && ok && !stop;
    free(buf);
    if (upload) {
        pthread_mutex_lock(&publish_lock);
        struct stat st;
        if (ok && !stat(path,&st)) {
            char backup[112];
            snprintf(backup,sizeof(backup),"%s.bak",tmp);
            if (!S_ISREG(st.st_mode) || !stat(backup,&st) || errno!=ENOENT || rename(path,backup)) ok=false;
            else if (rename(tmp,path)) {
                rename(backup,path);
                ok=false;
            } else remove(backup);
        } else if (ok) ok=errno==ENOENT && !rename(tmp,path);
        pthread_mutex_unlock(&publish_lock);
        if (!ok) remove(tmp);
    }
    return ok;
}

static bool passive(Session *c,bool extended) {
    drop(&c->passive);
    c->passive=listener(0);
    struct sockaddr_in local;
    socklen_t len=sizeof(local);
    if (c->passive==INVALID || getsockname(c->passive,(struct sockaddr*)&local,&len)) {
        drop(&c->passive);
        return reply(c->control,"425 Cannot listen");
    }
    unsigned port=ntohs(local.sin_port);
    const unsigned char *p=(const unsigned char*)&address;
    if (extended) return reply(c->control,"229 Entering Extended Passive Mode (|||%u|)",port);
    return reply(c->control,"227 Entering Passive Mode (%u,%u,%u,%u,%u,%u)",
                 p[0],p[1],p[2],p[3],port/256,port%256);
}

static Sock data_connection(Session *c) {
    Sock data=INVALID;
    for (int i=0;i<60 && !stop;i++) {
        int r=ready(c->passive,250);
        if (r<0) break;
        if (!r) continue;
        struct sockaddr_in peer;
        socklen_t len=sizeof(peer);
        data=accept(c->passive,(struct sockaddr*)&peer,&len);
        if (data==INVALID) break;
        if (peer.sin_addr.s_addr==c->peer) {
            tune(data);
            int size=1024*1024;
            setsockopt(data,SOL_SOCKET,SO_SNDBUF,(const void*)&size,sizeof(size));
            setsockopt(data,SOL_SOCKET,SO_RCVBUF,(const void*)&size,sizeof(size));
            break;
        }
        drop(&data);
    }
    drop(&c->passive);
    return data;
}

#define CMD(name) (!strcasecmp(cmd,name))
static bool command(Session *c,char *cmd) {
    Sock s=c->control;
    char *arg=strchr(cmd,' ');
    if (arg) { *arg++=0; while (*arg==' ') arg++; }
    else arg=cmd+strlen(cmd);
    if (CMD("QUIT")) { reply(s,"221 Bye"); return false; }
    if (CMD("SYST")) return reply(s,"215 UNIX Type: L8");
    if (CMD("FEAT")) return reply(s,"211-Features\r\n UTF8\r\n EPSV\r\n SIZE\r\n REST STREAM\r\n MDTM\r\n MLST type*;size*;modify*;perm*;UNIX.mode*;UNIX.owner*;UNIX.group*;\r\n211 End");
    if (CMD("OPTS") && (!strcasecmp(arg,"UTF8 ON") || !strcasecmp(arg,"UTF8") ||
                        !strcasecmp(arg,"UTF-8 ON"))) return reply(s,"200 UTF8 enabled");
    if (CMD("NOOP")) return reply(s,"200 OK");
    if (CMD("USER")) {
        c->logged=false;
        c->user=!strcasecmp(arg,"anonymous") || !strcasecmp(arg,"ftp");
        return reply(s,c->user?"331 Enter any password":"530 Anonymous only");
    }
    if (CMD("PASS") && c->user) {
        c->logged=true;
        return reply(s,"230 Anonymous login OK");
    }
    if (!c->logged) return reply(s,"530 Login first");
    if (CMD("TYPE")) return reply(s,"200 Type set");
    if (CMD("PWD") || CMD("XPWD")) return reply(s,"257 \"%s\"",c->cwd);
    if (CMD("PASV") || CMD("EPSV")) return passive(c,CMD("EPSV"));
    if (CMD("REST")) {
        char *end;
        errno=0;
        long long n=strtoll(arg,&end,10);
        if (errno || *end || end==arg || n<0) return reply(s,"501 Invalid offset");
        c->restart=n;
        return reply(s,"350 Restart accepted for RETR");
    }
    if (CMD("CDUP")) arg=strcmp(c->cwd,"/")?"..":"/";
    if (CMD("LIST") && *arg=='-') {
        arg+=strcspn(arg," ");
        if (*arg) arg++;
    }
    char rel[CAP],path[CAP+sizeof(ROOT)];
    if (!valid_utf8(arg) || !resolve(c->cwd,arg,rel)) return reply(s,"550 Bad path");
    snprintf(path,sizeof(path),ROOT "%s",rel);
    struct stat st={0};
    bool exists=!stat(path,&st);
    bool dir=exists && S_ISDIR(st.st_mode);
    if (!strcmp(rel,"/")) { exists=dir=true; st.st_size=0; st.st_mode=S_IFDIR; }
    if (CMD("CWD") || CMD("CDUP")) {
        if (!dir) return reply(s,"550 No directory");
        strcpy(c->cwd,rel);
        return reply(s,"250 OK");
    }
    if (CMD("MKD")) {
        if (!*arg || make_dir(path)) return reply(s,"550 Cannot create");
        return reply(s,"257 \"%s\" created",rel);
    }
    if (CMD("SIZE")) {
        if (!exists || dir) return reply(s,"550 No file");
        return reply(s,"213 %lld",(long long)st.st_size);
    }
    if (CMD("MLST")) {
        if (!exists) return reply(s,"550 No entry");
        return facts(s,path,rel,&st,true);
    }
    if (CMD("MDTM")) {
        struct tm t;
        char date[20];
        if (!exists || !modified(path,&st,&t) ||
            !strftime(date,sizeof(date),"%Y%m%d%H%M%S",&t))
            return reply(s,"550 Timestamp unavailable");
        return reply(s,"213 %s",date);
    }
    bool list=CMD("LIST") || CMD("NLST") || CMD("MLSD");
    bool upload=CMD("STOR");
    if (!list && !upload && !CMD("RETR")) return reply(s,"502 Unsupported");
    int64_t offset=c->restart;
    c->restart=0;
    if ((list && !dir) || (upload && (dir || offset || !*arg)) ||
        (CMD("RETR") && (!exists || dir || offset>st.st_size)))
        return reply(s,"550 Unavailable");
    if (c->passive==INVALID) return reply(s,"425 Use PASV or EPSV");
    if (!reply(s,"150 Opening binary connection")) return false;
    Sock data=data_connection(c);
    if (data==INVALID) return reply(s,"425 Data connection failed");
    bool ok=list ? listing(data,path,CMD("NLST"),CMD("MLSD"))
                 : transfer(c,data,path,upload,offset);
    drop(&data);
    return reply(s,ok?"226 Transfer complete":"426 Transfer failed");
}

static void *worker(void *ptr) {
    Session *c=ptr;
    Sock s=c->control;
    char line[1100],chunk[1024];
    size_t used=0;
    if (!reply(s,"220 SimpleFTP ready")) goto end;
    for (int idle=0;idle<1200 && !stop;idle++) {
        int r=ready(s,250);
        if (r<0) break;
        if (!r) continue;
        idle=0;
        int n=recv(s,chunk,sizeof(chunk),0);
        if (n<=0) break;
        for (int i=0;i<n;i++) {
            char ch=chunk[i];
            if (ch=='\n') {
                if (used && line[used-1]=='\r') used--;
                line[used]=0;
                if (!command(c,line)) goto end;
                used=0;
            } else {
                if (!ch || used>=sizeof(line)-1) goto end;
                line[used++]=ch;
            }
        }
    }
end:
    drop(&c->passive);
    drop(&c->control);
    c->done=true;
    return NULL;
}

static void accept_client(Sock server) {
    struct sockaddr_in peer;
    socklen_t len=sizeof(peer);
    Sock s=accept(server,(struct sockaddr*)&peer,&len);
    if (s==INVALID) return;
    if ((peer.sin_addr.s_addr & mask)!=(address & mask)) { drop(&s); return; }
    tune(s);
    for (int i=0;i<CLIENTS;i++) {
        Session *c=&slots[i];
        if (c->started) {
            if (!c->done) continue;
            pthread_join(c->thread,NULL);
        }
        *c=(Session){.control=s,.passive=INVALID,.peer=peer.sin_addr.s_addr,.cwd="/"};
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr,128*1024);
        int err=pthread_create(&c->thread,&attr,worker,c);
        pthread_attr_destroy(&attr);
        if (!err) { c->started=true; return; }
        break;
    }
    reply(s,"421 Busy");
    drop(&s);
}

#ifndef _WIN32
static bool running(PadState *pad) {
    if (!appletMainLoop()) return false;
    padUpdate(pad);
    return !(padGetButtonsDown(pad)&HidNpadButton_Plus);
}

static void screen(const char *status) {
    consoleClear();
    printf("\x1b[3;5HSimpleFTP\x1b[6;5H%s\x1b[8;5Hanonymous    /    SD card\x1b[12;5H+   Exit",status);
    consoleUpdate(NULL);
}
#endif

int main(void) {
#ifdef _WIN32
    WSADATA w;
    if (WSAStartup(MAKEWORD(2,2),&w)) return 1;
    address=htonl(INADDR_LOOPBACK);
    mask=htonl(0xffffffff);
    make_dir(ROOT);
    Sock server=listener(PORT);
    if (server==INVALID) return 2;
    puts("ready"); fflush(stdout);
    for (;;) {
        int r=ready(server,1000);
        if (r<0) break;
        if (r>0) accept_client(server);
    }
#else
    consoleInit(NULL);
    PadState pad;
    padConfigureInput(1,HidNpadStyleSet_NpadStandard);
    padInitializeAny(&pad);
    SocketInitConfig conf=*socketGetDefaultInitConfig();
    conf.tcp_tx_buf_size=conf.tcp_rx_buf_size=256*1024;
    conf.tcp_tx_buf_max_size=conf.tcp_rx_buf_max_size=1024*1024;
    conf.sb_efficiency=8;
    conf.num_bsd_sessions=8;
    conf.bsd_service_type=BsdServiceType_Auto;
    Result rc=socketInitialize(&conf);
    if (R_FAILED(rc)) rc=socketInitializeDefault();
    bool sockets=R_SUCCEEDED(rc);
    if (sockets) rc=nifmInitialize(NifmServiceType_User);
    if (R_FAILED(rc)) {
        char msg[80];
        snprintf(msg,sizeof(msg),"Network unavailable (0x%08X)",rc);
        screen(msg);
        while (running(&pad)) svcSleepThread(50000000);
        if (sockets) socketExit();
        consoleExit(NULL);
        return 1;
    }
    Sock server=INVALID;
    screen("Waiting for network...");
    while (running(&pad)) {
        if (server==INVALID) {
            uint32_t gateway,dns1,dns2;
            rc=nifmGetCurrentIpConfigInfo(&address,&mask,&gateway,&dns1,&dns2);
            if (R_SUCCEEDED(rc) && address && mask) {
                server=listener(PORT);
                if (server!=INVALID) {
                    char msg[80];
                    const unsigned char *ip=(const unsigned char*)&address;
                    snprintf(msg,sizeof(msg),"ftp://%u.%u.%u.%u:%d",ip[0],ip[1],ip[2],ip[3],PORT);
                    screen(msg);
                } else screen("Port 5000 unavailable. Retrying...");
            }
            if (server==INVALID) svcSleepThread(300000000);
            continue;
        }
        int r=ready(server,50);
        if (r>0) accept_client(server);
        if (r<0) break;
    }
    stop=true;
    drop(&server);
    for (int i=0;i<CLIENTS;i++) if (slots[i].started) pthread_join(slots[i].thread,NULL);
    nifmExit();
    socketExit();
    consoleExit(NULL);
#endif
    return 0;
}
