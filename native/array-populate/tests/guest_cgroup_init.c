#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void){
 assert(getpid()==1&&mount("proc","/proc","proc",0,NULL)==0);
 FILE *f=fopen("/proc/cmdline","r");char command[4096];assert(f&&fgets(command,sizeof(command),f)&&fclose(f)==0);
 assert(__builtin_strstr(command,"dsga_provider_cgroup_probe=1"));
 pid_t child=fork(),waited;int status;assert(child>=0);
 if(child==0){char *args[]={"/resourceguard.test","-test.run=^TestNativeArrayProviderGuestCgroupRealKernel$","-test.v","-test.timeout=45s",NULL};char *env[]={"PATH=/usr/bin:/bin","LANG=C","LC_ALL=C",NULL};execve(args[0],args,env);_exit(127);}
 do{waited=waitpid(child,&status,0);}while(waited<0&&errno==EINTR);
 printf("GUEST_CGROUP_CHILD exit=%d status=%d\n",waited==child?WIFEXITED(status):-1,waited==child&&WIFEXITED(status)?WEXITSTATUS(status):-1);fflush(stdout);sync();reboot(RB_POWER_OFF);return 2;
}
