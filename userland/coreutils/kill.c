/* NeonOS kill — Send signals to processes */
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>

static struct { const char *name; int num; } signals[] = {
    {"HUP",1},{"INT",2},{"QUIT",3},{"KILL",9},{"TERM",15},
    {"STOP",17},{"CONT",18},{"USR1",10},{"USR2",12},{NULL,0}
};

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Usage: kill [-SIGNAL] PID...\n");
        printf("Signals: HUP INT QUIT KILL TERM STOP CONT\n");
        return 1;
    }
    int sig = SIGTERM, start = 1;
    if (argv[1][0] == '-') {
        const char *sname = argv[1]+1;
        if (*sname >= '0' && *sname <= '9') {
            sig = atoi(sname);
        } else {
            for (int i=0; signals[i].name; i++) {
                if (strcasecmp(sname, signals[i].name)==0) {
                    sig=signals[i].num; break;
                }
            }
        }
        start = 2;
    }
    int ret = 0;
    for (int i=start; i<argc; i++) {
        pid_t pid = atoi(argv[i]);
        if (kill(pid, sig) < 0) {
            perror(argv[i]); ret=1;
        } else {
            printf("Sent signal %d to PID %d\n", sig, pid);
        }
    }
    return ret;
}
