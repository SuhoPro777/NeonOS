/* NeonOS cat — Concatenate files */
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>

void cat_file(FILE *f, bool number_lines, bool show_ends) {
    char line[65536];
    int lineno = 1;
    while (fgets(line, sizeof(line), f)) {
        if (number_lines) printf("%6d\t", lineno++);
        if (show_ends) {
            size_t len = strlen(line);
            if (len > 0 && line[len-1]=='\n') { line[len-1]='\0'; printf("%s$\n", line); }
            else printf("%s", line);
        } else {
            printf("%s", line);
        }
    }
}

int main(int argc, char *argv[]) {
    bool number_lines=false, show_ends=false;
    int start=1;
    for (int i=1;i<argc&&argv[i][0]=='-';i++,start++) {
        for (int j=1;argv[i][j];j++) {
            if(argv[i][j]=='n') number_lines=true;
            if(argv[i][j]=='A'||argv[i][j]=='e') show_ends=true;
        }
    }
    if (start >= argc) {
        cat_file(stdin, number_lines, show_ends);
        return 0;
    }
    int ret = 0;
    for (int i=start; i<argc; i++) {
        FILE *f = fopen(argv[i],"r");
        if (!f) { perror(argv[i]); ret=1; continue; }
        cat_file(f, number_lines, show_ends);
        fclose(f);
    }
    return ret;
}
