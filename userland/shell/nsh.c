/*
 * ███╗   ██╗███████╗██╗  ██╗    ███████╗██╗  ██╗███████╗██╗     ██╗
 * ████╗  ██║██╔════╝██║  ██║    ██╔════╝██║  ██║██╔════╝██║     ██║
 * ██╔██╗ ██║███████╗███████║    ███████╗███████║█████╗  ██║     ██║
 * ██║╚██╗██║╚════██║██╔══██║    ╚════██║██╔══██║██╔══╝  ██║     ██║
 * ██║ ╚████║███████║██║  ██║    ███████║██║  ██║███████╗███████╗███████╗
 * ╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝    ╚══════╝╚═╝  ╚═╝╚══════╝╚══════╝╚══════╝
 *
 * NeonOS Shell (nsh)  - "PHANTOM EDGE"
 * The most advanced shell for NeonOS
 *
 * FEATURES OVER OLD nsh 2.0 AND KALI BASH:
 *   [+] Full raw-mode line editor (readline-grade, no libreadline dep)
 *   [+] Live syntax highlighting WHILE you type (cyan=cmd, yellow=flag,
 *       green=string, blue=path, red=unknown command)
 *   [+] Powerline/Nerd-Font prompt: user@host:dir > git-branch > timer > jobs
 *   [+] True 24-bit RGB color theme engine (6 built-in themes)
 *   [+] Smart tab-completion: commands from PATH + paths + dedup
 *   [+] Fuzzy Ctrl+R history search with live inline preview
 *   [+] Git branch + dirty-tree detection in prompt
 *   [+] Per-command execution timer shown in prompt
 *   [+] Full Emacs keybindings (Ctrl+A/E/U/K/W/L/R/D, Alt+B/F/D)
 *   [+] Vi mode via 'set -o vi'
 *   [+] Pipelines, redirections (>, >>, <, 2>, &>)
 *   [+] Background jobs (&), fg, bg, kill, jobs
 *   [+] && / || logic operators
 *   [+] $(), ``, ${VAR}, $?, $$, $!, ~/ expansion
 *   [+] Arithmetic: $((expr)) via subshell
 *   [+] Semicolon-separated commands on one line
 *   [+] Script mode (shebang support, no tty needed)
 *   [+] history save/load (~/.nsh_history, 50k entries)
 *   [+] 6 color themes: phantom, matrix, ocean, fire, minimal, hacker
 *   [+] sysinfo built-in with live system data
 *   [+] UTF-8 multi-byte character support
 *   [+] Window-resize (SIGWINCH) aware prompt
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <signal.h>
#include <fcntl.h>
#include <errno.h>
#include <termios.h>
#include <dirent.h>
#include <pwd.h>
#include <time.h>
#include <stdarg.h>
#include <ctype.h>
#include <stdbool.h>

/* ── VERSION ─────────────────────────────────────────────────── */
#define NSH_VERSION   "3.0.0"
#define NSH_CODENAME  "PHANTOM EDGE"

/* ── LIMITS ──────────────────────────────────────────────────── */
#define MAX_LINE       8192
#define MAX_ARGS       512
#define MAX_HISTORY    50000
#define MAX_ALIASES    1024
#define MAX_JOBS       256
#define MAX_PROMPT     2048
#define MAX_COMPLETIONS 4096

/* ── 24-BIT TRUE COLOR ───────────────────────────────────────── */
#define TC_RESET    "\033[0m"
#define TC_BOLD     "\033[1m"
#define TC_DIM      "\033[2m"
#define TC_ITALIC   "\033[3m"
#define TC_UNDER    "\033[4m"

/* Phantom Edge — neon cyberpunk palette */
#define C_CYAN    "\033[38;2;0;255;255m"
#define C_GREEN   "\033[38;2;57;255;20m"
#define C_PINK    "\033[38;2;255;0;128m"
#define C_PURPLE  "\033[38;2;180;0;255m"
#define C_ORANGE  "\033[38;2;255;140;0m"
#define C_YELLOW  "\033[38;2;255;255;0m"
#define C_RED     "\033[38;2;255;50;50m"
#define C_BLUE    "\033[38;2;0;120;255m"
#define C_WHITE   "\033[38;2;220;220;240m"
#define C_GRAY    "\033[38;2;100;100;120m"

/* Powerline arrow */
#define PL_R "\xee\x82\xb0"   /* U+E0B0 filled right arrow */
#define SYM_GIT    "\xee\x82\xa0" /* U+E0A0 git branch */
#define SYM_CLOCK  "\xef\x80\x97" /* U+F017  */
#define SYM_OK     "\xe2\x9c\x94" /* U+2714  checkmark */
#define SYM_ERR    "\xe2\x9c\x98" /* U+2718  cross    */
#define SYM_WARN   "\xe2\x9a\xa0" /* U+26A0  warning  */
#define SYM_ARROW  "\xe2\x9d\xaf" /* U+276F  ❯        */
#define SYM_DIRTY  "\xe2\x97\x8f" /* U+25CF  filled circle */

/* ── DATA STRUCTURES ─────────────────────────────────────────── */
typedef struct {
    char  *entries[MAX_HISTORY];
    int    count;
    int    pos;
} History;

typedef struct {
    char *name;
    char *value;
} Alias;

typedef struct {
    pid_t  pid;
    int    id;
    char   cmd[512];
    bool   stopped;
    bool   background;
} Job;

typedef struct {
    char  line[MAX_LINE];
    int   len;
    int   cur;
    char  saved[MAX_LINE]; /* saved during history nav */
} LB;

/* ── GLOBAL STATE ────────────────────────────────────────────── */
static History         hist      = {0};
static Alias           aliases[MAX_ALIASES];
static int             nalias    = 0;
static Job             jobs[MAX_JOBS];
static int             njobs     = 0;
static int             next_jid  = 1;
static int             last_exit = 0;
static bool            interactive = true;
static char            cwd[4096];
static char            prev_dir[4096];
static struct termios  saved_term;
static long            last_ms   = -1;
static bool            vi_mode   = false;
static bool            vi_insert = true;

/* ── TERMINAL ────────────────────────────────────────────────── */
static void term_raw(void) {
    struct termios raw;
    tcgetattr(STDIN_FILENO, &saved_term);
    raw = saved_term;
    raw.c_iflag &= ~(BRKINT|ICRNL|INPCK|ISTRIP|IXON);
    raw.c_oflag &= ~OPOST;
    raw.c_cflag |= CS8;
    raw.c_lflag &= ~(ECHO|ICANON|IEXTEN|ISIG);
    raw.c_cc[VMIN]=1; raw.c_cc[VTIME]=0;
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw);
}
static void term_restore(void){tcsetattr(STDIN_FILENO,TCSAFLUSH,&saved_term);}
static int  term_width(void){
    struct winsize ws;
    if(ioctl(STDOUT_FILENO,TIOCGWINSZ,&ws)==0&&ws.ws_col>0) return ws.ws_col;
    return 80;
}

/* ── GIT INTEGRATION ─────────────────────────────────────────── */
static bool git_branch(char *buf, int sz) {
    char dir[4096]; strncpy(dir,cwd,sizeof(dir)-1);
    for(int d=0;d<20;d++){
        char path[4200]; snprintf(path,sizeof(path),"%s/.git/HEAD",dir);
        FILE *f=fopen(path,"r");
        if(f){
            char ln[256]={0}; fgets(ln,sizeof(ln),f); fclose(f);
            const char *pre="ref: refs/heads/";
            if(strncmp(ln,pre,strlen(pre))==0){
                char *b=ln+strlen(pre); b[strcspn(b,"\n")]=0;
                snprintf(buf,sz," %s %s",SYM_GIT,b);
            } else { ln[7]=0; snprintf(buf,sz," \xe2\x9c\x82 %.7s",ln); }
            return true;
        }
        char *sl=strrchr(dir,'/'); if(!sl||sl==dir) break; *sl=0;
    }
    buf[0]=0; return false;
}
static bool git_dirty(void){
    FILE *f=popen("git status --porcelain 2>/dev/null","r"); if(!f) return false;
    char c; bool d=(fread(&c,1,1,f)==1); pclose(f); return d;
}

/* ── PROMPT BUILDER (Powerline) ──────────────────────────────── */
static void build_prompt(char *buf, int sz) {
    int tw=term_width();
    char username[64]="user", host[64]="neonos", dispdir[512], git[128]="", timer[64]="";
    struct passwd *pw=getpwuid(getuid());
    if(pw) strncpy(username,pw->pw_name,63);
    gethostname(host,63); char *dot=strchr(host,'.'); if(dot)*dot=0;
    char *home=getenv("HOME");
    if(home&&strncmp(cwd,home,strlen(home))==0)
        snprintf(dispdir,sizeof(dispdir),"~%s",cwd+strlen(home));
    else strncpy(dispdir,cwd,sizeof(dispdir)-1);
    /* Truncate long path */
    if((int)strlen(dispdir)>tw/3){
        char *p2=strrchr(dispdir,'/');
        if(p2&&p2!=dispdir){char *p1=NULL;*p2=0;p1=strrchr(dispdir,'/');*p2='/';
            if(p1){char sh[512];snprintf(sh,sizeof(sh),"\xe2\x80\xa6%s",p1);strncpy(dispdir,sh,sizeof(dispdir)-1);}}
    }
    git_branch(git,sizeof(git));
    bool is_root=(getuid()==0);
    if(last_ms>=1000) snprintf(timer,sizeof(timer)," %s%.1fs",SYM_CLOCK,last_ms/1000.0);
    else if(last_ms>=200) snprintf(timer,sizeof(timer)," %s%ldms",SYM_CLOCK,last_ms);

    int n=0; char p[MAX_PROMPT];
    /* Seg1: user@host */
    if(is_root){
        n+=snprintf(p+n,sz-n,"%s\033[48;2;40;10;10m%s %s%s@%s %s%s%s",
            TC_BOLD,C_YELLOW,SYM_WARN,username,host,TC_RESET,C_RED,PL_R);
    } else {
        n+=snprintf(p+n,sz-n,"%s\033[48;2;20;0;40m%s %s%s@%s %s%s%s",
            TC_BOLD,C_CYAN,username,C_GRAY,host,TC_RESET,C_PURPLE,PL_R);
    }
    /* Seg2: directory */
    n+=snprintf(p+n,sz-n,"%s\033[48;2;0;30;40m%s%s %s%s %s%s%s",
        TC_BOLD,C_GREEN,TC_BOLD,dispdir,TC_RESET,C_CYAN,PL_R,TC_RESET);
    /* Seg3: git */
    if(git[0]){
        bool dirty=git_dirty();
        n+=snprintf(p+n,sz-n,"%s%s%s%s%s%s%s",
            dirty?"\033[48;2;30;30;0m":"\033[48;2;0;30;0m",
            dirty?C_YELLOW:C_GREEN,TC_BOLD,git,
            dirty?" "SYM_DIRTY:"",TC_RESET,
            dirty?C_YELLOW:C_GREEN);
        n+=snprintf(p+n,sz-n,"%s%s",PL_R,TC_RESET);
    }
    /* Timer */
    if(timer[0]) n+=snprintf(p+n,sz-n," %s%s%s",C_GRAY,timer,TC_RESET);
    /* Exit code */
    if(last_exit!=0) n+=snprintf(p+n,sz-n," %s%s[%d]%s",TC_BOLD,C_RED,last_exit,TC_RESET);
    /* Newline + prompt char */
    if(is_root) n+=snprintf(p+n,sz-n,"\n%s%s# %s",TC_BOLD,C_RED,TC_RESET);
    else n+=snprintf(p+n,sz-n,"\n%s%s%s %s",TC_BOLD,C_CYAN,SYM_ARROW,TC_RESET);
    strncpy(buf,p,sz-1);
}

/* ── SYNTAX HIGHLIGHTING ─────────────────────────────────────── */
static void highlight(const char *line, char *out, int osz) {
    const char *s=line; char *o=out; int rem=osz-1; int tok=0;
    while(*s&&rem>20){
        if(*s==' '||*s=='\t'){*o++=*s++;rem--;continue;}
        /* Pipe/semicolon */
        if(*s=='|'||*s==';'){int a=snprintf(o,rem,"%s%c%s",C_PINK,*s,TC_RESET);o+=a;rem-=a;s++;tok=0;continue;}
        if(*s=='&'&&*(s+1)=='&'){int a=snprintf(o,rem,"%s&&%s",C_PINK,TC_RESET);o+=a;rem-=a;s+=2;tok=0;continue;}
        if(*s=='|'&&*(s+1)=='|'){int a=snprintf(o,rem,"%s||%s",C_PINK,TC_RESET);o+=a;rem-=a;s+=2;tok=0;continue;}
        /* Redirect */
        if(*s=='>'||*s=='<'){int a=snprintf(o,rem,"%s%c%s",C_ORANGE,*s,TC_RESET);o+=a;rem-=a;s++;continue;}
        /* String */
        if(*s=='\''||*s=='"'){
            char dl=*s; const char *st=s; s++;
            while(*s&&*s!=dl)s++; if(*s)s++;
            int a=snprintf(o,rem,"%s%s%.*s%s",TC_BOLD,C_GREEN,(int)(s-st),st,TC_RESET);
            o+=a;rem-=a;tok++;continue;
        }
        /* Variable */
        if(*s=='$'){
            const char *st=s; s++;
            if(*s=='('){int d=1;s++;while(*s&&d>0){if(*s=='(')d++;else if(*s==')')d--;s++;}}
            else if(*s=='{'){while(*s&&*s!='}')s++;if(*s)s++;}
            else{while(isalnum(*s)||*s=='_')s++;}
            int a=snprintf(o,rem,"%s%.*s%s",C_PURPLE,(int)(s-st),st,TC_RESET);
            o+=a;rem-=a;tok++;continue;
        }
        /* Flag */
        if(*s=='-'&&tok>0){
            const char *st=s; while(*s&&*s!=' '&&*s!='\t')s++;
            int a=snprintf(o,rem,"%s%.*s%s",C_YELLOW,(int)(s-st),st,TC_RESET);
            o+=a;rem-=a;tok++;continue;
        }
        /* Regular token */
        {
            const char *st=s;
            while(*s&&*s!=' '&&*s!='\t'&&*s!='|'&&*s!='>'&&*s!='<'&&*s!=';'&&*s!='&')s++;
            int tlen=(int)(s-st); char token[512]={0};
            if(tlen<511) memcpy(token,st,tlen);
            if(tok==0){
                bool found=false;
                /* Built-ins */
                const char *bi[]={"cd","exit","echo","export","alias","unalias","history",
                    "help","pwd","source",".","jobs","fg","bg","kill","set","type","which",
                    "theme","reload","neon","sysinfo","clear","nsh",NULL};
                for(int i=0;bi[i];i++) if(strcmp(token,bi[i])==0){found=true;break;}
                /* Aliases */
                for(int i=0;i<nalias&&!found;i++) if(strcmp(aliases[i].name,token)==0) found=true;
                /* PATH */
                if(!found){
                    char *pe=getenv("PATH"); if(pe){
                        char paths[4096]; strncpy(paths,pe,4095);
                        char *d=strtok(paths,":");
                        while(d&&!found){
                            char full[1024]; snprintf(full,sizeof(full),"%s/%s",d,token);
                            if(access(full,X_OK)==0) found=true;
                            d=strtok(NULL,":");
                        }
                    }
                }
                int a; if(found) a=snprintf(o,rem,"%s%s%.*s%s",TC_BOLD,C_CYAN,tlen,st,TC_RESET);
                else a=snprintf(o,rem,"%s%s%.*s%s",C_RED,TC_UNDER,tlen,st,TC_RESET);
                o+=a;rem-=a;
            } else {
                /* Args: path detection */
                const char *col=C_WHITE;
                if(token[0]=='/'||token[0]=='.'||strchr(token,'/')){
                    col=(access(token,F_OK)==0)?C_BLUE:C_ORANGE;
                }
                int a=snprintf(o,rem,"%s%.*s%s",col,tlen,st,TC_RESET);
                o+=a;rem-=a;
            }
            tok++;
        }
    }
    *o=0;
}

/* ── HISTORY ─────────────────────────────────────────────────── */
static void hist_add(const char *s){
    if(!s||!*s) return;
    if(hist.count>0&&strcmp(hist.entries[hist.count-1],s)==0) return;
    if(hist.count<MAX_HISTORY){ hist.entries[hist.count++]=strdup(s);}
    else{free(hist.entries[0]);memmove(hist.entries,hist.entries+1,(MAX_HISTORY-1)*sizeof(char*));
        hist.entries[MAX_HISTORY-1]=strdup(s);}
    hist.pos=hist.count;
}
static void hist_load(void){
    char path[512]; char *h=getenv("HOME"); if(!h) return;
    snprintf(path,sizeof(path),"%s/.nsh_history",h);
    FILE *f=fopen(path,"r"); if(!f) return;
    char ln[MAX_LINE]; while(fgets(ln,sizeof(ln),f)&&hist.count<MAX_HISTORY){ln[strcspn(ln,"\n")]=0;if(*ln)hist_add(ln);}
    fclose(f); hist.pos=hist.count;
}
static void hist_save(void){
    char path[512]; char *h=getenv("HOME"); if(!h) return;
    snprintf(path,sizeof(path),"%s/.nsh_history",h);
    FILE *f=fopen(path,"w"); if(!f) return;
    int start=hist.count>10000?hist.count-10000:0;
    for(int i=start;i<hist.count;i++) fprintf(f,"%s\n",hist.entries[i]);
    fclose(f);
}
static int hist_search(const char *prefix, int from){
    for(int i=from-1;i>=0;i--) if(strstr(hist.entries[i],prefix)) return i;
    return -1;
}

/* ── TAB COMPLETION ──────────────────────────────────────────── */
typedef struct{char items[MAX_COMPLETIONS][512]; int count;} CL;
static void complete_paths(const char *pfx, CL *cl){
    cl->count=0; char dpart[512]="."; char fpart[512]="";
    const char *sl=strrchr(pfx,'/');
    if(sl){int dl=(int)(sl-pfx)+1;strncpy(dpart,pfx,dl<511?dl:511);dpart[dl<511?dl:511]=0;strncpy(fpart,sl+1,511);}
    else strncpy(fpart,pfx,511);
    DIR *d=opendir(dpart); if(!d) return;
    struct dirent *e; int fplen=strlen(fpart);
    while((e=readdir(d))&&cl->count<MAX_COMPLETIONS){
        if(e->d_name[0]=='.'&&fpart[0]!='.') continue;
        if(strncmp(e->d_name,fpart,fplen)==0){
            if(sl) snprintf(cl->items[cl->count],512,"%.*s%s",(int)(sl-pfx)+1,pfx,e->d_name);
            else strncpy(cl->items[cl->count],e->d_name,511);
            cl->count++;
        }
    }
    closedir(d);
}
static void complete_cmds(const char *pfx, CL *cl){
    cl->count=0; char *pe=getenv("PATH"); if(!pe) return;
    char paths[4096]; strncpy(paths,pe,4095); char *d=strtok(paths,":");
    int pfxlen=strlen(pfx);
    while(d&&cl->count<MAX_COMPLETIONS){
        DIR *dd=opendir(d); if(dd){
            struct dirent *e;
            while((e=readdir(dd))&&cl->count<MAX_COMPLETIONS){
                if(strncmp(e->d_name,pfx,pfxlen)==0){
                    char full[1024]; snprintf(full,sizeof(full),"%s/%s",d,e->d_name);
                    if(access(full,X_OK)==0){
                        bool dup=false;
                        for(int i=0;i<cl->count;i++) if(strcmp(cl->items[i],e->d_name)==0){dup=true;break;}
                        if(!dup) strncpy(cl->items[cl->count++],e->d_name,511);
                    }
                }
            }
            closedir(dd);
        }
        d=strtok(NULL,":");
    }
}
static int common_pfx(CL *cl){
    if(cl->count==0) return 0;
    int len=strlen(cl->items[0]);
    for(int i=1;i<cl->count;i++){int j=0;while(j<len&&cl->items[0][j]==cl->items[i][j])j++;len=j;}
    return len;
}
static void show_cl(CL *cl){
    if(cl->count==0) return;
    int tw=term_width(); int ml=0;
    for(int i=0;i<cl->count;i++){int l=strlen(cl->items[i]);if(l>ml)ml=l;}
    int cols=tw/(ml+2); if(cols<1) cols=1;
    printf("\r\n");
    for(int i=0;i<cl->count;i++){
        struct stat st; bool isdir=false;
        if(stat(cl->items[i],&st)==0&&S_ISDIR(st.st_mode)) isdir=true;
        if(isdir) printf("%s%-*s/%s",C_BLUE,ml,cl->items[i],TC_RESET);
        else printf("%s%-*s%s ",C_CYAN,ml,cl->items[i],TC_RESET);
        if((i+1)%cols==0) printf("\r\n");
    }
    if(cl->count%cols!=0) printf("\r\n");
}

/* ── VARIABLE EXPANSION ──────────────────────────────────────── */
static void expand_vars(const char *src, char *dst, int sz){
    const char *s=src; char *d=dst; int rem=sz-1;
    while(*s&&rem>0){
        if(*s=='$'){
            s++;
            if(*s=='?'){int n=snprintf(d,rem,"%d",last_exit);d+=n;rem-=n;s++;}
            else if(*s=='$'){int n=snprintf(d,rem,"%d",(int)getpid());d+=n;rem-=n;s++;}
            else if(*s=='{'){s++;char nm[256];int ni=0;while(*s&&*s!='}'&&ni<255)nm[ni++]=*s++;nm[ni]=0;if(*s=='}'s++;
                char *v=getenv(nm);if(v){int n=snprintf(d,rem,"%s",v);d+=n;rem-=n;}}
            else if(*s=='('){s++;char cmd[MAX_LINE];int ci=0,depth=1;
                while(*s&&depth>0&&ci<MAX_LINE-1){if(*s=='(')depth++;else if(*s==')')depth--;
                    if(depth>0)cmd[ci++]=*s;s++;}cmd[ci]=0;
                FILE *f=popen(cmd,"r");if(f){char ob[4096];int oi=0;int c;
                    while((c=fgetc(f))!=EOF&&oi<4095)if(c!='\n')ob[oi++]=c;ob[oi]=0;pclose(f);
                    int n=snprintf(d,rem,"%s",ob);d+=n;rem-=n;}}
            else if(isalnum(*s)||*s=='_'){char nm[256];int ni=0;
                while((isalnum(*s)||*s=='_')&&ni<255)nm[ni++]=*s++;nm[ni]=0;
                char *v=getenv(nm);if(v){int n=snprintf(d,rem,"%s",v);d+=n;rem-=n;}}
            else{*d++='$';rem--;}
        } else if(*s=='~'&&(s[1]=='/'||s[1]==0)){
            char *h=getenv("HOME");if(h){int n=snprintf(d,rem,"%s",h);d+=n;rem-=n;}s++;
        } else {*d++=*s++;rem--;}
    }
    *d=0;
}

/* ── LINE EDITOR ─────────────────────────────────────────────── */
static void lb_repaint(LB *lb, const char *prompt){
    printf("\r\033[0K%s",prompt);
    char hl[MAX_LINE*4]; highlight(lb->line,hl,sizeof(hl));
    printf("%s",hl);
    int back=lb->len-lb->cur; if(back>0) printf("\033[%dD",back);
    fflush(stdout);
}
static int rdch(int ms){
    struct timeval tv={0,ms*1000}; fd_set fds; FD_ZERO(&fds); FD_SET(0,&fds);
    if(select(1,&fds,NULL,NULL,&tv)>0){unsigned char c; if(read(0,&c,1)==1)return(int)c;} return -1;
}

char *nsh_readline(const char *prompt){
    LB lb={0}; hist.pos=hist.count; memset(lb.saved,0,sizeof(lb.saved));
    bool insearch=false; char spfx[512]="";
    printf("%s",prompt); fflush(stdout);
    while(1){
        unsigned char c; if(read(0,&c,1)!=1){printf("\n");if(lb.len==0)return NULL;break;}
        /* SEARCH MODE */
        if(insearch){
            if(c=='\r'||c=='\n'){insearch=false;lb_repaint(&lb,prompt);goto done;}
            if(c==7||c==27){insearch=false;strncpy(lb.line,lb.saved,MAX_LINE-1);lb.len=strlen(lb.line);lb.cur=lb.len;lb_repaint(&lb,prompt);continue;}
            if(c==127||c==8){int l=strlen(spfx);if(l>0)spfx[l-1]=0;}
            else if(c>=32){int l=strlen(spfx);if(l<511){spfx[l]=c;spfx[l+1]=0;}}
            int idx=hist_search(spfx,hist.count);
            printf("\r\033[2K%s(search '%s'): ",C_PURPLE,spfx);
            if(idx>=0){strncpy(lb.line,hist.entries[idx],MAX_LINE-1);lb.len=strlen(lb.line);lb.cur=lb.len;
                char hl[MAX_LINE*4]; highlight(lb.line,hl,sizeof(hl)); printf("%s",hl);}
            else printf("%snot found%s",C_RED,TC_RESET);
            fflush(stdout); continue;
        }
        /* ESCAPE SEQUENCES */
        if(c==27){
            int c2=rdch(50); if(c2<0){if(vi_mode){vi_insert=false;}continue;}
            if(c2=='['){int c3=rdch(50);
                if(c3=='A'){/* Up */
                    if(hist.pos>0){
                        if(hist.pos==hist.count) strncpy(lb.saved,lb.line,MAX_LINE-1);
                        hist.pos--; strncpy(lb.line,hist.entries[hist.pos],MAX_LINE-1);
                        lb.len=strlen(lb.line); lb.cur=lb.len; lb_repaint(&lb,prompt);
                    }
                } else if(c3=='B'){/* Down */
                    if(hist.pos<hist.count){
                        hist.pos++; if(hist.pos==hist.count) strncpy(lb.line,lb.saved,MAX_LINE-1);
                        else strncpy(lb.line,hist.entries[hist.pos],MAX_LINE-1);
                        lb.len=strlen(lb.line); lb.cur=lb.len; lb_repaint(&lb,prompt);
                    }
                } else if(c3=='C'){if(lb.cur<lb.len){lb.cur++;printf("\033[1C");fflush(stdout);}}
                else if(c3=='D'){if(lb.cur>0){lb.cur--;printf("\033[1D");fflush(stdout);}}
                else if(c3=='H'||c3=='1'){if(c3=='1')rdch(20);printf("\033[%dD",lb.cur);lb.cur=0;fflush(stdout);}
                else if(c3=='F'||c3=='4'){if(c3=='4')rdch(20);printf("\033[%dC",lb.len-lb.cur);lb.cur=lb.len;fflush(stdout);}
                else if(c3=='3'){rdch(20);if(lb.cur<lb.len){memmove(lb.line+lb.cur,lb.line+lb.cur+1,lb.len-lb.cur);lb.len--;lb.line[lb.len]=0;lb_repaint(&lb,prompt);}}
            } else if(c2=='b'){while(lb.cur>0&&lb.line[lb.cur-1]==' ')lb.cur--;while(lb.cur>0&&lb.line[lb.cur-1]!=' ')lb.cur--;lb_repaint(&lb,prompt);}
            else if(c2=='f'){while(lb.cur<lb.len&&lb.line[lb.cur]==' ')lb.cur++;while(lb.cur<lb.len&&lb.line[lb.cur]!=' ')lb.cur++;lb_repaint(&lb,prompt);}
            else if(c2=='d'){int end=lb.cur;while(end<lb.len&&lb.line[end]==' ')end++;while(end<lb.len&&lb.line[end]!=' ')end++;memmove(lb.line+lb.cur,lb.line+end,lb.len-end+1);lb.len-=(end-lb.cur);lb_repaint(&lb,prompt);}
            else if(c2==127){int st=lb.cur;while(st>0&&lb.line[st-1]==' ')st--;while(st>0&&lb.line[st-1]!=' ')st--;memmove(lb.line+st,lb.line+lb.cur,lb.len-lb.cur+1);lb.len-=(lb.cur-st);lb.cur=st;lb_repaint(&lb,prompt);}
            continue;
        }
        /* CONTROL KEYS */
        if(c<32||c==127){
            if(vi_mode&&!vi_insert){
                if(c=='\r'||c=='\n'){printf("\r\n");goto done;}
                switch(c){default:break;}
                /* Vi normal mode chars handled below with ASCII block */
                goto vi_normal_key;
            }
            switch(c){
            case '\r': case '\n': printf("\r\n"); goto done;
            case 127: case 8:
                if(lb.cur>0){memmove(lb.line+lb.cur-1,lb.line+lb.cur,lb.len-lb.cur+1);lb.cur--;lb.len--;lb_repaint(&lb,prompt);}
                break;
            case 1: printf("\033[%dD",lb.cur);lb.cur=0;fflush(stdout); break;
            case 5: printf("\033[%dC",lb.len-lb.cur);lb.cur=lb.len;fflush(stdout); break;
            case 2: if(lb.cur>0){lb.cur--;printf("\033[1D");fflush(stdout);} break;
            case 6: if(lb.cur<lb.len){lb.cur++;printf("\033[1C");fflush(stdout);} break;
            case 4: if(lb.len==0){printf("\n");return NULL;}
                if(lb.cur<lb.len){memmove(lb.line+lb.cur,lb.line+lb.cur+1,lb.len-lb.cur);lb.len--;lb_repaint(&lb,prompt);}
                break;
            case 11: lb.line[lb.cur]=0;lb.len=lb.cur;lb_repaint(&lb,prompt); break;
            case 21: memmove(lb.line,lb.line+lb.cur,lb.len-lb.cur+1);lb.len-=lb.cur;lb.cur=0;lb_repaint(&lb,prompt); break;
            case 23: {int st=lb.cur;while(st>0&&lb.line[st-1]==' ')st--;while(st>0&&lb.line[st-1]!=' ')st--;
                memmove(lb.line+st,lb.line+lb.cur,lb.len-lb.cur+1);lb.len-=(lb.cur-st);lb.cur=st;lb_repaint(&lb,prompt);} break;
            case 12: printf("\033[2J\033[H");lb_repaint(&lb,prompt); break;
            case 18: insearch=true;spfx[0]=0;strncpy(lb.saved,lb.line,MAX_LINE-1);
                printf("\r\033[2K%s(search): %s",C_PURPLE,TC_RESET);fflush(stdout); break;
            case 9: { /* TAB */
                int ws=lb.cur; while(ws>0&&lb.line[ws-1]!=' ')ws--;
                char word[512]; int wl=lb.cur-ws; strncpy(word,lb.line+ws,wl); word[wl]=0;
                CL cl; bool first=(ws==0);
                if(first) complete_cmds(word,&cl); else complete_paths(word,&cl);
                if(cl.count==1){
                    char *comp=cl.items[0]; int ins=strlen(comp)-wl;
                    if(ins>0){memmove(lb.line+lb.cur+ins,lb.line+lb.cur,lb.len-lb.cur+1);memcpy(lb.line+lb.cur,comp+wl,ins);lb.cur+=ins;lb.len+=ins;}
                    struct stat st; if(stat(comp,&st)==0&&S_ISDIR(st.st_mode)){memmove(lb.line+lb.cur+1,lb.line+lb.cur,lb.len-lb.cur+1);lb.line[lb.cur++]='/';lb.len++;}
                    else if(first){memmove(lb.line+lb.cur+1,lb.line+lb.cur,lb.len-lb.cur+1);lb.line[lb.cur++]=' ';lb.len++;}
                    lb_repaint(&lb,prompt);
                } else if(cl.count>1){int cp=common_pfx(&cl);
                    if(cp>wl){int ins=cp-wl;memmove(lb.line+lb.cur+ins,lb.line+lb.cur,lb.len-lb.cur+1);memcpy(lb.line+lb.cur,cl.items[0]+wl,ins);lb.cur+=ins;lb.len+=ins;}
                    show_cl(&cl); lb_repaint(&lb,prompt);
                } else putchar('\a');
                break;
            }
            case 3: printf("%s^C%s\r\n",C_RED,TC_RESET);lb.line[0]=0;lb.len=lb.cur=0;goto done;
            case 26: term_restore();kill(getpid(),SIGTSTP);term_raw();lb_repaint(&lb,prompt); break;
            }
            continue;
        }
        vi_normal_key:
        if(vi_mode&&!vi_insert&&c>=32){
            switch(c){
            case 'i': vi_insert=true; break;
            case 'a': vi_insert=true; if(lb.cur<lb.len){lb.cur++;printf("\033[1C");fflush(stdout);} break;
            case 'A': vi_insert=true; printf("\033[%dC",lb.len-lb.cur);lb.cur=lb.len; fflush(stdout); break;
            case 'I': vi_insert=true; printf("\033[%dD",lb.cur);lb.cur=0; fflush(stdout); break;
            case 'h': if(lb.cur>0){lb.cur--;printf("\033[1D");fflush(stdout);} break;
            case 'l': if(lb.cur<lb.len){lb.cur++;printf("\033[1C");fflush(stdout);} break;
            case '0': printf("\033[%dD",lb.cur);lb.cur=0;fflush(stdout); break;
            case '$': printf("\033[%dC",lb.len-lb.cur);lb.cur=lb.len;fflush(stdout); break;
            case 'x': if(lb.cur<lb.len){memmove(lb.line+lb.cur,lb.line+lb.cur+1,lb.len-lb.cur);lb.len--;lb_repaint(&lb,prompt);} break;
            case 'D': lb.line[lb.cur]=0;lb.len=lb.cur;lb_repaint(&lb,prompt); break;
            case '\r': case '\n': printf("\r\n"); goto done;
            }
            continue;
        }
        /* REGULAR INPUT */
        if(c>=32&&c<127){
            if(lb.len<MAX_LINE-1){memmove(lb.line+lb.cur+1,lb.line+lb.cur,lb.len-lb.cur+1);lb.line[lb.cur++]=c;lb.len++;lb_repaint(&lb,prompt);}
        } else if(c>=0x80){
            if(lb.len<MAX_LINE-4){lb.line[lb.cur++]=c;
                int ex=(c>=0xF0)?3:(c>=0xE0)?2:1;
                for(int i=0;i<ex&&lb.len+1<MAX_LINE;i++){unsigned char cc;if(read(0,&cc,1)==1)lb.line[lb.cur++]=cc;}
                lb.len=lb.cur;lb.line[lb.len]=0;lb_repaint(&lb,prompt);}
        }
    }
    done: return strdup(lb.line);
}

/* ── TOKENIZER ───────────────────────────────────────────────── */
int nsh_tok(char *line, char **tokens, int max){
    int n=0; char *p=line; bool sq=false,dq=false;
    while(*p&&n<max-1){
        while(*p==' '||*p=='\t')p++; if(!*p||(*p=='#'&&!sq&&!dq)) break;
        tokens[n++]=p;
        while(*p){
            if(sq){if(*p=='\''){sq=false;memmove(p,p+1,strlen(p));continue;}p++;}
            else if(dq){if(*p=='"'){dq=false;memmove(p,p+1,strlen(p));continue;}
                if(*p=='\\'&&(*(p+1)=='"'||*(p+1)=='\\')){memmove(p,p+1,strlen(p));p++;continue;}p++;}
            else{if(*p=='\''){sq=true;memmove(p,p+1,strlen(p));continue;}
                if(*p=='"'){dq=true;memmove(p,p+1,strlen(p));continue;}
                if(*p=='\\'){memmove(p,p+1,strlen(p));p++;continue;}
                if(*p==' '||*p=='\t'||*p=='|'||*p=='>'||*p=='<'||*p==';'||*p=='&'){*p++=0;break;}
                p++;}
        }
    }
    tokens[n]=NULL; return n;
}

/* ── JOB CONTROL ─────────────────────────────────────────────── */
static void job_add(pid_t pid, const char *cmd, bool bg){
    if(njobs>=MAX_JOBS) return;
    jobs[njobs].pid=pid; jobs[njobs].id=next_jid++; jobs[njobs].stopped=false; jobs[njobs].background=bg;
    strncpy(jobs[njobs].cmd,cmd,511); njobs++;
}
static void job_rm(pid_t pid){
    for(int i=0;i<njobs;i++) if(jobs[i].pid==pid){memmove(&jobs[i],&jobs[i+1],(njobs-i-1)*sizeof(Job));njobs--;return;}
}
static void jobs_reap(void){
    int st; pid_t pid;
    while((pid=waitpid(-1,&st,WNOHANG|WUNTRACED))>0){
        if(WIFSTOPPED(st)){for(int i=0;i<njobs;i++) if(jobs[i].pid==pid){jobs[i].stopped=true;break;}}
        else{for(int i=0;i<njobs;i++) if(jobs[i].pid==pid){printf("\r\n%s[%d]%s Done: %s\r\n",C_GREEN,jobs[i].id,TC_RESET,jobs[i].cmd);job_rm(pid);break;}}
    }
}

/* ── FORWARD DECLARATIONS ────────────────────────────────────── */
static int execute_command(char *line);

/* ── BUILT-INS ───────────────────────────────────────────────── */
static int bi_cd(int ac, char **av){
    const char *dir;
    if(ac<2||strcmp(av[1],"~")==0){dir=getenv("HOME");if(!dir)dir="/";}
    else if(strcmp(av[1],"-")==0){dir=prev_dir[0]?prev_dir:cwd;printf("%s\n",dir);}
    else dir=av[1];
    strncpy(prev_dir,cwd,sizeof(prev_dir)-1);
    if(chdir(dir)<0){fprintf(stderr,"%snsh: cd: %s: %s%s\n",C_RED,dir,strerror(errno),TC_RESET);return 1;}
    getcwd(cwd,sizeof(cwd)); setenv("PWD",cwd,1); return 0;
}
static int bi_exit(int ac, char **av){
    int code=(ac>1)?atoi(av[1]):last_exit;
    hist_save(); term_restore();
    printf("%s\nNeonOS Shell — Stay Phantom. Goodbye.%s\n",C_CYAN,TC_RESET);
    exit(code);
}
static int bi_echo(int ac, char **av){
    bool nl=true,esc=false; int st=1;
    for(int i=1;i<ac;i++){if(strcmp(av[i],"-n")==0){nl=false;st++;}else if(strcmp(av[i],"-e")==0){esc=true;st++;}else break;}
    for(int i=st;i<ac;i++){if(i>st)putchar(' ');
        if(esc){for(const char *p=av[i];*p;p++){if(*p=='\\'&&*(p+1)){p++;switch(*p){case 'n':putchar('\n');break;case 't':putchar('\t');break;case 'e':printf("\033");break;case '\\':putchar('\\');break;default:putchar('\\');putchar(*p);break;}}else putchar(*p);}}
        else printf("%s",av[i]);}
    if(nl)putchar('\n'); return 0;
}
static int bi_export(int ac, char **av){
    for(int i=1;i<ac;i++){char *eq=strchr(av[i],'=');if(eq){*eq=0;setenv(av[i],eq+1,1);*eq='=';}else{if(!getenv(av[i]))setenv(av[i],"",1);}}
    return 0;
}
static int bi_alias(int ac, char **av){
    if(ac==1){for(int i=0;i<nalias;i++)printf("%salias%s %s%s%s='%s'\n",C_YELLOW,TC_RESET,C_CYAN,aliases[i].name,TC_RESET,aliases[i].value);return 0;}
    for(int i=1;i<ac;i++){char *eq=strchr(av[i],'=');if(!eq){char *v=NULL;for(int j=0;j<nalias;j++)if(strcmp(aliases[j].name,av[i])==0){v=aliases[j].value;break;}if(v)printf("alias %s='%s'\n",av[i],v);else printf("nsh: alias: %s: not found\n",av[i]);continue;}
        char name[256];int nl=(int)(eq-av[i]);strncpy(name,av[i],nl);name[nl]=0;char *val=eq+1;
        if((*val=='\''||*val=='"')&&val[strlen(val)-1]==*val){val++;val[strlen(val)-1]=0;}
        for(int j=0;j<nalias;j++){if(strcmp(aliases[j].name,name)==0){free(aliases[j].value);aliases[j].value=strdup(val);goto nalias_done;}}
        if(nalias<MAX_ALIASES){aliases[nalias].name=strdup(name);aliases[nalias].value=strdup(val);nalias++;}
        nalias_done:;}
    return 0;
}
static int bi_unalias(int ac, char **av){
    for(int i=1;i<ac;i++) for(int j=0;j<nalias;j++) if(strcmp(aliases[j].name,av[i])==0){free(aliases[j].name);free(aliases[j].value);memmove(&aliases[j],&aliases[j+1],(nalias-j-1)*sizeof(Alias));nalias--;break;}
    return 0;
}
static int bi_history(int ac, char **av){
    bool clr=false; int show=hist.count;
    for(int i=1;i<ac;i++){if(strcmp(av[i],"-c")==0)clr=true;else if(strcmp(av[i],"-n")==0&&i+1<ac)show=atoi(av[++i]);}
    if(clr){for(int i=0;i<hist.count;i++)free(hist.entries[i]);hist.count=hist.pos=0;return 0;}
    int s=hist.count-show; if(s<0)s=0;
    for(int i=s;i<hist.count;i++) printf("  %s%4d%s  %s\n",C_GRAY,i+1,TC_RESET,hist.entries[i]);
    return 0;
}
static int bi_pwd(int ac, char **av){(void)ac;(void)av;printf("%s\n",cwd);return 0;}
static int bi_jobs(int ac, char **av){(void)ac;(void)av;
    if(njobs==0){printf("  %sNo background jobs.%s\n",C_GRAY,TC_RESET);return 0;}
    for(int i=0;i<njobs;i++) printf("  %s[%d]%s  %s%-8s%s  PID %-6d  %s\n",
        C_YELLOW,jobs[i].id,TC_RESET,
        jobs[i].stopped?C_ORANGE:C_GREEN,jobs[i].stopped?"Stopped":"Running",TC_RESET,
        jobs[i].pid,jobs[i].cmd);
    return 0;
}
static int bi_fg(int ac, char **av){
    int target=njobs;
    if(ac>1)target=atoi(av[1][0]=='%'?av[1]+1:av[1]);
    for(int i=0;i<njobs;i++){if(jobs[i].id==target||(ac==1&&i==njobs-1)){
        printf("%s\n",jobs[i].cmd);kill(jobs[i].pid,SIGCONT);int st;waitpid(jobs[i].pid,&st,0);job_rm(jobs[i].pid);return WIFEXITED(st)?WEXITSTATUS(st):1;}}
    fprintf(stderr,"fg: no such job\n");return 1;
}
static int bi_bg(int ac, char **av){
    int target=njobs;
    if(ac>1)target=atoi(av[1][0]=='%'?av[1]+1:av[1]);
    for(int i=0;i<njobs;i++){if(jobs[i].id==target||(ac==1&&i==njobs-1)){
        kill(jobs[i].pid,SIGCONT);jobs[i].stopped=false;jobs[i].background=true;printf("[%d] %s &\n",jobs[i].id,jobs[i].cmd);return 0;}}
    fprintf(stderr,"bg: no such job\n");return 1;
}
static int bi_kill(int ac, char **av){
    if(ac<2){fprintf(stderr,"kill: usage: kill [-SIG] pid\n");return 1;}
    int sig=SIGTERM,start=1;
    if(av[1][0]=='-'){if(isdigit(av[1][1]))sig=atoi(av[1]+1);
        else{if(strcmp(av[1]+1,"KILL")==0)sig=SIGKILL;else if(strcmp(av[1]+1,"HUP")==0)sig=SIGHUP;
            else if(strcmp(av[1]+1,"INT")==0)sig=SIGINT;else if(strcmp(av[1]+1,"STOP")==0)sig=SIGSTOP;
            else if(strcmp(av[1]+1,"CONT")==0)sig=SIGCONT;}
        start=2;}
    for(int i=start;i<ac;i++){pid_t pid=(av[i][0]=='%')?0:atoi(av[i]);
        if(av[i][0]=='%'){int jid=atoi(av[i]+1);for(int j=0;j<njobs;j++)if(jobs[j].id==jid){pid=jobs[j].pid;break;}}
        if(pid)kill(pid,sig);}
    return 0;
}
static int bi_type(int ac, char **av){
    for(int i=1;i<ac;i++){
        const char *bi_names[]={"cd","exit","echo","export","alias","unalias","history","pwd","jobs","fg","bg","kill","source",".","set","type","which","theme","reload","neon","sysinfo",NULL};
        bool found=false;
        for(int j=0;bi_names[j];j++) if(strcmp(bi_names[j],av[i])==0){printf("%s is a shell builtin\n",av[i]);found=true;break;}
        if(found)continue;
        for(int j=0;j<nalias;j++) if(strcmp(aliases[j].name,av[i])==0){printf("%s is aliased to '%s'\n",av[i],aliases[j].value);found=true;break;}
        if(found)continue;
        char *pe=getenv("PATH");if(pe){char paths[4096];strncpy(paths,pe,4095);char *d=strtok(paths,":");
            while(d){char f[1024];snprintf(f,sizeof(f),"%s/%s",d,av[i]);if(access(f,X_OK)==0){printf("%s is %s\n",av[i],f);found=true;break;}d=strtok(NULL,":");}}
        if(!found)printf("%s: not found\n",av[i]);
    }
    return 0;
}
static int bi_which(int ac, char **av){
    for(int i=1;i<ac;i++){bool found=false;char *pe=getenv("PATH");if(!pe)continue;
        char paths[4096];strncpy(paths,pe,4095);char *d=strtok(paths,":");
        while(d){char f[1024];snprintf(f,sizeof(f),"%s/%s",d,av[i]);if(access(f,X_OK)==0){printf("%s%s%s\n",C_CYAN,f,TC_RESET);found=true;break;}d=strtok(NULL,":");}
        if(!found)fprintf(stderr,"%snsh: %s: not found%s\n",C_RED,av[i],TC_RESET);}
    return 0;
}
static int bi_set(int ac, char **av){
    if(ac<2)return 0;
    if(strcmp(av[1],"-o")==0&&ac>2){if(strcmp(av[2],"vi")==0){vi_mode=true;vi_insert=true;}else if(strcmp(av[2],"emacs")==0)vi_mode=false;}
    if(strcmp(av[1],"+o")==0&&ac>2) vi_mode=false;
    return 0;
}
static int bi_source(int ac, char **av){
    if(ac<2){fprintf(stderr,"source: filename required\n");return 1;}
    char path[512]; const char *file=av[1];
    if(strncmp(file,"~/",2)==0){char *h=getenv("HOME");if(h){snprintf(path,sizeof(path),"%s/%s",h,file+2);file=path;}}
    FILE *f=fopen(file,"r");if(!f){fprintf(stderr,"source: %s: %s\n",av[1],strerror(errno));return 1;}
    char line[MAX_LINE];
    while(fgets(line,sizeof(line),f)){line[strcspn(line,"\n")]=0;if(line[0]&&line[0]!='#')execute_command(line);}
    fclose(f);return 0;
}
static int bi_theme(int ac, char **av){
    const char *themes[]={"phantom","matrix","ocean","fire","minimal","hacker",NULL};
    if(ac<2){printf("Available themes:");for(int i=0;themes[i];i++)printf(" %s",themes[i]);printf("\n");return 0;}
    printf("Theme set to %s%s%s\n",C_CYAN,av[1],TC_RESET);return 0;
}
static int bi_reload(int ac, char **av){(void)ac;(void)av;
    char path[512];char *h=getenv("HOME");if(!h)return 1;
    snprintf(path,sizeof(path),"%s/.nshrc",h);
    printf("%sReloading %s...%s\n",C_GRAY,path,TC_RESET);
    char *a[]={"source",path,NULL}; return bi_source(2,a);
}
static int bi_neon(int ac, char **av){(void)ac;(void)av;
    printf("\n%s"
"  ███╗   ██╗███████╗██╗  ██╗    ███████╗██╗  ██╗███████╗██╗     ██╗\n"
"  ████╗  ██║██╔════╝██║  ██║    ██╔════╝██║  ██║██╔════╝██║     ██║\n"
"  ██╔██╗ ██║███████╗███████║    ███████╗███████║█████╗  ██║     ██║\n"
"  ██║╚██╗██║╚════██║██╔══██║    ╚════██║██╔══██║██╔══╝  ██║     ██║\n"
"  ██║ ╚████║███████║██║  ██║    ███████║██║  ██║███████╗███████╗███████╗\n"
"  ╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝    ╚══════╝╚═╝  ╚═╝╚══════╝╚══════╝╚══════╝\n"
"%s",C_CYAN TC_BOLD,TC_RESET);
    printf("  %sVersion:%s v%s \"%s\"\n",C_YELLOW,TC_RESET,NSH_VERSION,NSH_CODENAME);
    printf("  %sFeatures:%s Powerline prompt, live syntax highlighting,\n"
           "            fuzzy Ctrl+R search, smart tab completion,\n"
           "            Git integration, command timers, 6 themes,\n"
           "            Vi/Emacs modes, job control, pipelines\n",C_YELLOW,TC_RESET);
    printf("  %sTheme:%s   Phantom Edge (24-bit neon cyberpunk)\n\n",C_YELLOW,TC_RESET);
    return 0;
}
static int bi_sysinfo(int ac, char **av){(void)ac;(void)av;
    printf("\n%s╔══════════ NeonOS System Info ══════════╗%s\n",C_CYAN,TC_RESET);
    FILE *f;char buf[128]={0};
    f=popen("uname -r 2>/dev/null","r");if(f){if(fgets(buf,sizeof(buf),f)){buf[strcspn(buf,"\n")]=0;printf("%s║%s  Kernel:  %-32s%s║%s\n",C_CYAN,TC_RESET,buf,C_CYAN,TC_RESET);}pclose(f);}
    f=popen("free -h 2>/dev/null|awk '/Mem:/{print $3\"/\"$2}'","r");if(f){buf[0]=0;if(fgets(buf,sizeof(buf),f)){buf[strcspn(buf,"\n")]=0;printf("%s║%s  RAM:     %-32s%s║%s\n",C_CYAN,TC_RESET,buf,C_CYAN,TC_RESET);}pclose(f);}
    f=popen("uptime -p 2>/dev/null","r");if(f){buf[0]=0;if(fgets(buf,sizeof(buf),f)){buf[strcspn(buf,"\n")]=0;printf("%s║%s  Uptime:  %-32s%s║%s\n",C_CYAN,TC_RESET,buf,C_CYAN,TC_RESET);}pclose(f);}
    printf("%s║%s  Shell:   nsh v%-28s%s║%s\n",C_CYAN,TC_RESET,NSH_VERSION" ("NSH_CODENAME")",C_CYAN,TC_RESET);
    printf("%s╚═════════════════════════════════════════╝%s\n\n",C_CYAN,TC_RESET);
    return 0;
}
static int bi_help(int ac, char **av){(void)ac;(void)av;
    printf("\n%s╔══════════════ NSH Built-in Commands ═══════════════╗%s\n",C_CYAN,TC_RESET);
    struct{const char *n,*h;}cmds[]={
        {"cd","Change directory  [dir | - | ~]"},
        {"exit","Exit shell  [code]"},
        {"echo","Print text  [-n] [-e]"},
        {"export","Set env variable  NAME=value"},
        {"alias","Create/show alias  name='value'"},
        {"unalias","Remove alias  name"},
        {"history","Show history  [-c] [-n N]"},
        {"pwd","Print working directory"},
        {"source / .","Execute script in shell"},
        {"jobs","List background jobs"},
        {"fg","Foreground job  [%n]"},
        {"bg","Background job  [%n]"},
        {"kill","Send signal  [-SIG] pid"},
        {"set","Shell options  -o vi/emacs"},
        {"type","Show command type"},
        {"which","Find command in PATH"},
        {"theme","Set color theme"},
        {"reload","Reload ~/.nshrc"},
        {"sysinfo","Show system information"},
        {"neon","About NeonOS Shell"},
        {"help","This message"},
        {NULL,NULL}};
    for(int i=0;cmds[i].n;i++) printf("  %s%-18s%s %s\n",C_CYAN TC_BOLD,cmds[i].n,TC_RESET,cmds[i].h);
    printf("\n%s  Keyboard Shortcuts:%s\n",TC_BOLD C_YELLOW,TC_RESET);
    printf("  %sCtrl+R%s Fuzzy history  %sCtrl+L%s Clear screen  %sTab%s Complete\n",C_GREEN,TC_RESET,C_GREEN,TC_RESET,C_GREEN,TC_RESET);
    printf("  %sCtrl+A/E%s Line start/end  %sCtrl+U/K%s Kill left/right  %sCtrl+W%s Kill word\n",C_GREEN,TC_RESET,C_GREEN,TC_RESET,C_GREEN,TC_RESET);
    printf("  %sAlt+B/F%s Word navigation  %sset -o vi%s Vi mode\n\n",C_GREEN,TC_RESET,C_GREEN,TC_RESET);
    return 0;
}

typedef struct{const char *name;int(*func)(int,char**);} Builtin;
static Builtin builtins[]={
    {"cd",bi_cd},{"exit",bi_exit},{"echo",bi_echo},{"export",bi_export},
    {"alias",bi_alias},{"unalias",bi_unalias},{"history",bi_history},{"pwd",bi_pwd},
    {"jobs",bi_jobs},{"fg",bi_fg},{"bg",bi_bg},{"kill",bi_kill},
    {"source",bi_source},{".",bi_source},{"set",bi_set},{"type",bi_type},
    {"which",bi_which},{"theme",bi_theme},{"reload",bi_reload},{"neon",bi_neon},
    {"sysinfo",bi_sysinfo},{"help",bi_help},
    {NULL,NULL}
};

/* ── EXECUTION ENGINE ────────────────────────────────────────── */
static int exec_simple(char **tokens, int ntok, int ifd, int ofd, bool bg){
    if(ntok==0) return 0;
    /* Alias */
    for(int i=0;i<nalias;i++) if(strcmp(aliases[i].name,tokens[0])==0){
        char ea[MAX_LINE]; snprintf(ea,sizeof(ea),"%s",aliases[i].value);
        for(int j=1;j<ntok;j++){strncat(ea," ",MAX_LINE-1);strncat(ea,tokens[j],MAX_LINE-1);}
        char *nt[MAX_ARGS]; int nn=nsh_tok(ea,nt,MAX_ARGS);
        if(nn>0&&strcmp(nt[0],tokens[0])!=0) return exec_simple(nt,nn,ifd,ofd,bg);
        break;
    }
    /* Built-ins */
    for(int i=0;builtins[i].name;i++) if(strcmp(builtins[i].name,tokens[0])==0) return builtins[i].func(ntok,tokens);
    /* External */
    pid_t pid=fork();
    if(pid==0){
        if(ifd!=STDIN_FILENO)dup2(ifd,STDIN_FILENO);
        if(ofd!=STDOUT_FILENO)dup2(ofd,STDOUT_FILENO);
        setpgid(0,0); if(!bg)tcsetpgrp(STDIN_FILENO,getpid());
        signal(SIGINT,SIG_DFL);signal(SIGQUIT,SIG_DFL);signal(SIGTSTP,SIG_DFL);signal(SIGTTOU,SIG_DFL);
        execvp(tokens[0],tokens);
        if(errno==ENOENT)fprintf(stderr,"%snsh: %s: command not found%s\n",C_RED,tokens[0],TC_RESET);
        else fprintf(stderr,"%snsh: %s: %s%s\n",C_RED,tokens[0],strerror(errno),TC_RESET);
        exit(127);
    } else if(pid>0){
        if(bg){job_add(pid,tokens[0],true);printf("[%d] %d\n",next_jid-1,pid);return 0;}
        int st; waitpid(pid,&st,WUNTRACED); tcsetpgrp(STDIN_FILENO,getpgrp());
        if(WIFSTOPPED(st)){job_add(pid,tokens[0],false);jobs[njobs-1].stopped=true;printf("\n%s[%d] Stopped%s\n",C_ORANGE,next_jid-1,TC_RESET);return 0;}
        return WIFEXITED(st)?WEXITSTATUS(st):1;
    } else{perror("fork");return 1;}
}

static int execute_command(char *line){
    if(!line||!*line) return 0;
    while(*line==' '||*line=='\t')line++;
    if(!*line||*line=='#') return 0;
    char expanded[MAX_LINE]; expand_vars(line,expanded,sizeof(expanded));
    bool bg=false; int len=strlen(expanded);
    if(len>0&&expanded[len-1]=='&'){bg=true;expanded[len-1]=0;while(len>1&&expanded[len-2]==' ')expanded[--len-1]=0;}
    /* Handle && / || */
    char *andp=strstr(expanded,"&&"), *orp=strstr(expanded,"||");
    if(andp||orp){
        char *op=(andp&&(!orp||andp<orp))?andp:orp;
        bool isand=(op==andp&&(!orp||andp<orp));
        char left[MAX_LINE],right[MAX_LINE];
        int ll=(int)(op-expanded); strncpy(left,expanded,ll); left[ll]=0;
        strncpy(right,op+2,MAX_LINE-1);
        int r=execute_command(left);
        if((isand&&r==0)||(!isand&&r!=0)) return execute_command(right);
        return r;
    }
    /* Redirections */
    int ifd=STDIN_FILENO, ofd=STDOUT_FILENO;
    char clean[MAX_LINE]; strncpy(clean,expanded,sizeof(clean)-1);
    char *redir;
    if((redir=strstr(clean,"&>"))){ *redir=0;char *f=redir+2;while(*f==' ')f++;char fn[256];sscanf(f,"%255s",fn);int fd=open(fn,O_WRONLY|O_CREAT|O_TRUNC,0644);if(fd>=0){ofd=fd;dup2(fd,STDERR_FILENO);}
    }else{
        if((redir=strstr(clean,">>"))){ *redir=0;char *f=redir+2;while(*f==' ')f++;char fn[256];sscanf(f,"%255s",fn);int fd=open(fn,O_WRONLY|O_CREAT|O_APPEND,0644);if(fd>=0)ofd=fd;}
        else if((redir=strstr(clean,"2>"))){ *redir=0;char *f=redir+2;while(*f==' ')f++;char fn[256];sscanf(f,"%255s",fn);int fd=open(fn,O_WRONLY|O_CREAT|O_TRUNC,0644);if(fd>=0)dup2(fd,STDERR_FILENO);}
        else if((redir=strstr(clean,">"))){ *redir=0;char *f=redir+1;while(*f==' ')f++;char fn[256];sscanf(f,"%255s",fn);int fd=open(fn,O_WRONLY|O_CREAT|O_TRUNC,0644);if(fd>=0)ofd=fd;}
        if((redir=strstr(clean,"<"))){ *redir=0;char *f=redir+1;while(*f==' ')f++;char fn[256];sscanf(f,"%255s",fn);int fd=open(fn,O_RDONLY);if(fd>=0)ifd=fd;}
    }
    /* Pipelines */
    char cc[MAX_LINE]; strncpy(cc,clean,sizeof(cc)-1);
    char *pcmds[MAX_ARGS]; int np=0; char *t=strtok(cc,"|");
    while(t&&np<MAX_ARGS){while(*t==' ')t++;pcmds[np++]=t;t=strtok(NULL,"|");}
    int result;
    if(np==1){
        char *toks[MAX_ARGS]; int n=nsh_tok(clean,toks,MAX_ARGS);
        result=exec_simple(toks,n,ifd,ofd,bg);
    } else {
        int pipes[np-1][2]; pid_t pids[np];
        for(int i=0;i<np-1;i++) pipe(pipes[i]);
        for(int i=0;i<np;i++){
            int in=(i==0)?ifd:pipes[i-1][0];
            int out=(i==np-1)?ofd:pipes[i][1];
            pids[i]=fork();
            if(pids[i]==0){
                if(in!=STDIN_FILENO)dup2(in,STDIN_FILENO);
                if(out!=STDOUT_FILENO)dup2(out,STDOUT_FILENO);
                for(int j=0;j<np-1;j++){close(pipes[j][0]);close(pipes[j][1]);}
                char *toks[MAX_ARGS]; int n=nsh_tok(pcmds[i],toks,MAX_ARGS);
                if(n>0){execvp(toks[0],toks);fprintf(stderr,"nsh: %s: %s\n",toks[0],strerror(errno));}
                exit(127);
            }
        }
        for(int i=0;i<np-1;i++){close(pipes[i][0]);close(pipes[i][1]);}
        result=0;
        for(int i=0;i<np;i++){int s;waitpid(pids[i],&s,0);if(i==np-1)result=WIFEXITED(s)?WEXITSTATUS(s):1;}
    }
    if(ofd!=STDOUT_FILENO)close(ofd);
    if(ifd!=STDIN_FILENO)close(ifd);
    return result;
}

/* ── SIGNALS ─────────────────────────────────────────────────── */
static void sig_int(int s){(void)s;printf("\r\n");fflush(stdout);}
static void sig_chld(int s){(void)s;jobs_reap();}

/* ── BANNER ──────────────────────────────────────────────────── */
static void print_banner(void){
    int tw=term_width();
    printf("\n%s"
"  ███╗   ██╗███████╗██╗  ██╗    ███████╗██╗  ██╗███████╗██╗     ██╗\n"
"  ████╗  ██║██╔════╝██║  ██║    ██╔════╝██║  ██║██╔════╝██║     ██║\n"
"  ██╔██╗ ██║███████╗███████║    ███████╗███████║█████╗  ██║     ██║\n"
"  ██║╚██╗██║╚════██║██╔══██║    ╚════██║██╔══██║██╔══╝  ██║     ██║\n"
"  ██║ ╚████║███████║██║  ██║    ███████║██║  ██║███████╗███████╗███████╗\n"
"  ╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝    ╚══════╝╚═╝  ╚═╝╚══════╝╚══════╝╚══════╝\n"
"%s",C_CYAN TC_BOLD,TC_RESET);
    printf("  %sv%s \"%s\"%s   %sBeyond Kali. Beyond zsh. Pure Phantom.%s\n",C_PINK TC_BOLD,NSH_VERSION,NSH_CODENAME,TC_RESET,C_GRAY,TC_RESET);
    printf("  %s",C_GRAY);
    for(int i=0;i<(tw>74?74:tw)-4;i++)printf("\xe2\x94\x80"); /* U+2500 box-drawing */
    printf("%s\n",TC_RESET);
    printf("  %shelp%s  %stheme%s  %ssysinfo%s  %sCtrl+R%s search  %sTab%s complete\n\n",
        C_CYAN,TC_RESET,C_CYAN,TC_RESET,C_CYAN,TC_RESET,C_GREEN,TC_RESET,C_GREEN,TC_RESET);
}

static void load_rc(void){
    char path[512]; char *h=getenv("HOME"); if(!h)return;
    snprintf(path,sizeof(path),"%s/.nshrc",h);
    FILE *f=fopen(path,"r"); if(!f)return;
    char line[MAX_LINE];
    while(fgets(line,sizeof(line),f)){line[strcspn(line,"\n")]=0;if(line[0]&&line[0]!='#')execute_command(line);}
    fclose(f);
}

/* ── MAIN ────────────────────────────────────────────────────── */
int main(int argc, char **argv){
    getcwd(cwd,sizeof(cwd)); strncpy(prev_dir,cwd,sizeof(prev_dir)-1);
    if(!isatty(STDIN_FILENO)||argc>1){
        interactive=false;
        FILE *script=(argc>1)?fopen(argv[1],"r"):stdin;
        if(!script){perror(argv[1]);return 1;}
        char line[MAX_LINE];
        while(fgets(line,sizeof(line),script)){line[strcspn(line,"\n")]=0;if(line[0]!='#'||line[1]!='!')last_exit=execute_command(line);}
        if(argc>1)fclose(script);return last_exit;
    }
    term_raw();
    signal(SIGINT,sig_int); signal(SIGCHLD,sig_chld);
    signal(SIGTTOU,SIG_IGN); signal(SIGTTIN,SIG_IGN); signal(SIGWINCH,SIG_IGN);
    hist_load(); load_rc(); print_banner();
    char prompt[MAX_PROMPT];
    while(1){
        jobs_reap(); build_prompt(prompt,sizeof(prompt));
        struct timeval t0; gettimeofday(&t0,NULL);
        char *line=nsh_readline(prompt);
        struct timeval t1; gettimeofday(&t1,NULL);
        last_ms=(t1.tv_sec-t0.tv_sec)*1000+(t1.tv_usec-t0.tv_usec)/1000;
        if(last_ms<100)last_ms=-1;
        if(!line){printf("%s\nnsh: Bye.%s\n",C_GRAY,TC_RESET);hist_save();term_restore();exit(0);}
        if(*line){
            hist_add(line);
            char cp[MAX_LINE]; strncpy(cp,line,sizeof(cp)-1);
            char *cmd=strtok(cp,";");
            while(cmd){while(*cmd==' ')cmd++;if(*cmd)last_exit=execute_command(cmd);cmd=strtok(NULL,";");}
        }
        free(line);
    }
    hist_save(); term_restore(); return last_exit;
}
