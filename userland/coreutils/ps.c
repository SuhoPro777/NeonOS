/* NeonOS ps — Process Status */
#include <stdio.h>
#include <stdlib.h>
#include <dirent.h>
#include <string.h>
#include <sys/stat.h>
#include <pwd.h>
#include <unistd.h>

int main(int argc, char *argv[]) {
    int show_all = 0, show_forest = 0, show_wide = 0;
    for (int i=1;i<argc;i++) {
        if (strstr(argv[i],"a")) show_all=1;
        if (strstr(argv[i],"f")) show_forest=1;
        if (strstr(argv[i],"w")) show_wide=1;
    }
    printf("  %6s %-12s %5s %5s %s\n","PID","USER","CPU","MEM","COMMAND");
    printf("  %s\n","────────────────────────────────────────────");

    DIR *proc = opendir("/proc"); if(!proc) return 1;
    struct dirent *ent;
    while ((ent=readdir(proc))) {
        if (!atoi(ent->d_name)) continue;
        char path[64],comm[256]="",line[512];
        snprintf(path,sizeof(path),"/proc/%s/comm",ent->d_name);
        FILE *f=fopen(path,"r");
        if(f){fgets(comm,sizeof(comm),f);fclose(f);comm[strcspn(comm,"\n")]=0;}

        /* Get user */
        char uname[32]="?";
        snprintf(path,sizeof(path),"/proc/%s/status",ent->d_name);
        f=fopen(path,"r");
        if(f){
            while(fgets(line,sizeof(line),f)){
                unsigned uid;
                if(sscanf(line,"Uid:\t%u",&uid)==1){
                    struct passwd *pw=getpwuid(uid);
                    if(pw) strncpy(uname,pw->pw_name,31);
                    break;
                }
            }
            fclose(f);
        }

        /* Get stats */
        long utime=0,stime=0; long long rss=0;
        snprintf(path,sizeof(path),"/proc/%s/stat",ent->d_name);
        f=fopen(path,"r");
        if(f){
            long dummy; long long rss2;
            fscanf(f,"%*d %*s %*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u "
                   "%ld %ld %*d %*d %*d %*d %*d %*d %*u %*u %lld",&utime,&stime,&rss2);
            rss=rss2*4/1024; fclose(f);
        }
        float cpu=(float)(utime+stime)/sysconf(_SC_CLK_TCK);
        if(!show_all && atoi(ent->d_name)>1000 && getuid()!=0 &&
           strcmp(uname,getlogin()?getlogin():"")!=0) continue;
        printf("  %6s %-12s %5.1f %5lld %s\n",
               ent->d_name,uname,cpu,rss,comm);
    }
    closedir(proc);
    return 0;
}
