#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
static void finish(int code){printf("HOST_BACKING_GUEST_INIT_RESULT code=%d\n",code);fflush(stdout);sync();reboot(RB_POWER_OFF);_exit(code);}
static int put(const char *name,const char *value){int fd=open(name,O_WRONLY|O_CLOEXEC|O_NOFOLLOW);if(fd<0){perror(name);return -1;}size_t n=strlen(value);ssize_t done=write(fd,value,n);int e=errno;close(fd);errno=e;if(done!=(ssize_t)n){perror(name);return -1;}return 0;}
int main(void){
 if(getpid()!=1)return 99;
 (void)mkdir("/proc",0755);(void)mkdir("/sys",0755);(void)mkdir("/dev",0755);(void)mkdir("/tmp",01777);
 if(mount("proc","/proc","proc",0,NULL)||mount("sysfs","/sys","sysfs",0,NULL)){perror("base mount");finish(91);}
 (void)mount("devtmpfs","/dev","devtmpfs",0,NULL);(void)chmod("/tmp",01777);
 FILE *cmd=fopen("/proc/cmdline","r");char boot[4096]={0};if(!cmd||!fgets(boot,sizeof(boot),cmd)||!strstr(boot,"dsga_host_backing_component=1"))finish(92);fclose(cmd);
 (void)mkdir("/sys/fs/cgroup",0755);if(mount("none","/sys/fs/cgroup","cgroup2",0,NULL)){perror("cgroup mount");finish(93);}
 if(put("/sys/fs/cgroup/cgroup.subtree_control","+cpu +memory +pids +hugetlb"))finish(94);
 if(mkdir("/sys/fs/cgroup/host-backing-component",0700))finish(95);
 if(put("/sys/fs/cgroup/host-backing-component/memory.max","268435456")||put("/sys/fs/cgroup/host-backing-component/memory.swap.max","0")||put("/sys/fs/cgroup/host-backing-component/pids.max","96")||put("/sys/fs/cgroup/host-backing-component/cpu.max","100000 100000")||put("/sys/fs/cgroup/host-backing-component/hugetlb.2MB.max","16777216")||put("/sys/fs/cgroup/host-backing-component/hugetlb.2MB.rsvd.max","16777216"))finish(96);
 if(access("/sys/fs/cgroup/host-backing-component/hugetlb.1GB.max",F_OK)==0){if(put("/sys/fs/cgroup/host-backing-component/hugetlb.1GB.max","0")||put("/sys/fs/cgroup/host-backing-component/hugetlb.1GB.rsvd.max","0"))finish(97);}
 FILE *sha=fopen("/qemu.sha256","r");char hash[80]={0};if(!sha||!fgets(hash,sizeof(hash),sha))finish(98);fclose(sha);hash[strcspn(hash,"\r\n")]=0;if(strlen(hash)!=64)finish(98);
 pid_t child=fork();if(child<0)finish(99);if(child==0){char pid[32];snprintf(pid,sizeof(pid),"%ld",(long)getpid());if(put("/sys/fs/cgroup/host-backing-component/cgroup.procs",pid))_exit(101);setenv("DSGA_HOST_BACKING_GUEST_COMPONENT","1",1);setenv("DSGA_HOST_BACKING_QEMU_SHA256",hash,1);setenv("GOMAXPROCS","2",1);execl("/hostbacking.test","/hostbacking.test","-test.run=^TestHostBackingActualQEMUWithinIsolatedGuest$","-test.v","-test.count=1","-test.timeout=60s",(char *)NULL);perror("exec test");_exit(102);}
 int status=0;if(waitpid(child,&status,0)!=child)finish(103);printf("HOST_BACKING_GUEST_CHILD exited=%d code=%d signal=%d\n",WIFEXITED(status),WIFEXITED(status)?WEXITSTATUS(status):-1,WIFSIGNALED(status)?WTERMSIG(status):0);finish(WIFEXITED(status)&&WEXITSTATUS(status)==0?0:104);
}
