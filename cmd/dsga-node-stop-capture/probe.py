"""Trusted node-local read-only observer, embedded in the Go capture binary."""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys

P=Path

class CaptureFailure(Exception):
    pass

class CRIVersionMismatch(ValueError):
    pass


def staged(stage, read, *args):
    try:
        return read(*args)
    except CRIVersionMismatch:
        reason = 'cri_version_not_bound'
    except FileNotFoundError:
        reason = 'source_disappeared'
    except PermissionError:
        reason = 'source_access_denied'
    except subprocess.TimeoutExpired:
        reason = 'source_timeout'
    except (KeyError, ValueError, subprocess.SubprocessError, OSError):
        reason = 'source_contract_failed'
    raise CaptureFailure(f'{stage}:{reason}')

def require(condition,message):
    if not condition:raise ValueError(message)

def canonical_id(s):
    require(isinstance(s,str) and re.fullmatch('[a-f0-9]{64}',s),'invalid runtime ID')
    return s

def file_hash(f):
    digest=hashlib.sha256()
    for chunk in iter(lambda:f.read(1024*1024),b''):digest.update(chunk)
    return digest.hexdigest()

def checked_binary(path,digest):
    p=P(path)
    require(p.is_absolute() and p.resolve()==p and re.fullmatch('[a-f0-9]{64}',digest),'noncanonical approved tool')
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022,'untrusted runtime CLI permissions')
        with os.fdopen(os.dup(fd),'rb') as f:
            require(file_hash(f)==digest,'runtime CLI differs from approved SHA256')
        return fd
    except BaseException:
        os.close(fd);raise

def execute(fd,argv):
    proc=subprocess.run(argv,executable='/proc/self/fd/'+str(fd),pass_fds=(fd,),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                        timeout=18,check=False,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','LC_ALL':'C','HOME':'/nonexistent'})
    require(proc.returncode==0 and len(proc.stdout)<=8<<20,'native read-only command incomplete')
    return proc.stdout

def process_identity(pid):
    p=P('/proc')/str(pid)
    start=int((p/'stat').read_text().rsplit(')',1)[1].split()[19])
    exe=os.readlink(p/'exe')
    with (p/'exe').open('rb') as f:
        digest=file_hash(f)
    require(start>0 and not exe.endswith(' (deleted)'),'runtime process lacks a stable executable')
    return (start,exe,digest)

def namespaces(pid):
    return {k:str((P('/proc')/str(pid)/'ns'/n).stat().st_ino) for k,n in [('pid','pid'),('mount','mnt'),('cgroup','cgroup')]}

def peer(path):
    node=os.stat(path)
    require(stat.S_ISSOCK(node.st_mode),'approved CRI socket does not exist')
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(3);s.connect(path)
        pid,uid,_=struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        require(uid==0 and pid>1,'invalid CRI server peer')
        birth,exe,digest=process_identity(pid)
    return dict(pid=pid,start_ticks=birth,executable=exe,sha256=digest,socket_device=node.st_dev,socket_inode=node.st_ino)

def kernel_scan():
    mount=None
    for line in P('/proc/self/mountinfo').read_text().splitlines():
        left,right=line.split(' - ',1);fields=left.split()
        if fields[4]=='/sys/fs/cgroup':
            require(mount is None,'ambiguous cgroup mount')
            mount=dict(root=fields[3],point=fields[4],fs_type=right.split()[0])
    require(mount==dict(root='/',point='/sys/fs/cgroup',fs_type='cgroup2'),'unified host cgroup mount required')
    def onerror(error):raise error
    root=P('/sys/fs/cgroup')
    dirs=['/'+str(P(parent).relative_to(root)) if P(parent)!=root else '/' for parent,_,_ in os.walk(root,onerror=onerror)]
    pids=sorted(int(p.name) for p in P('/proc').iterdir() if p.name.isdecimal())
    processes=[]
    for pid in pids:
        lines=(P('/proc')/str(pid)/'cgroup').read_text().splitlines()
        require(len(lines)==1 and lines[0].startswith('0::/'),'incomplete unified process cgroup')
        processes.append(dict(pid=pid,cgroup_paths=[lines[0][3:]]))
    return dict(mount=mount,cgroup_dirs=dirs,walk_errors=[],walk_truncated=False,proc_enumerated=pids,processes=processes,proc_errors=[],issues=[])

def runtime_inventory(crictl,ctr,s):
    def cri(*args):return execute(crictl,['crictl','--runtime-endpoint='+s['cri_endpoint'],*args])
    def tasks(*args):return [canonical_id(x) for x in execute(ctr,['ctr','--address',s['resolved_socket'],'--namespace','k8s.io',*args]).decode().splitlines()]
    vals=dict(line.split(':',1) for line in cri('version').decode().splitlines() if ':' in line)
    version={k.strip().lower():v.strip() for k,v in vals.items()}
    expected=s['runtime_version']
    reported=version.get('runtimeversion','')
    # RKE2 containerd reports a leading v over CRI while its Node status omits it.
    # Compare the whole approved release, including its downstream suffix.
    matches=reported==expected or (re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?',expected)
                                    and reported=='v'+expected)
    if not (version.get('runtimename')=='containerd' and matches and version.get('runtimeapiversion')=='v1'):
        raise CRIVersionMismatch('wrong CRI service version')
    raw=json.loads(cri('ps','--all','--output','json'))['containers']
    boxes=json.loads(cri('pods','--output','json'))['items']
    cmap={'CONTAINER_CREATED':0,'CONTAINER_RUNNING':1,'CONTAINER_EXITED':2,'CONTAINER_UNKNOWN':3};smap={'SANDBOX_READY':0,'SANDBOX_NOTREADY':1}
    cs=[dict(id=canonical_id(c['id']),pod_uid=c['labels']['io.kubernetes.pod.uid'],sandbox_id=canonical_id(c['podSandboxId']),state=cmap[c['state']]) for c in raw]
    ss=[dict(id=canonical_id(v['id']),pod_uid=v['metadata']['uid'],state=smap[v['state']]) for v in boxes]
    return dict(cri_container_exit=0,cri_sandbox_exit=0,ctr_exit=0,ctr_namespace='k8s.io',containers=cs,sandboxes=ss,ctr_container_ids=tasks('containers','list','--quiet')),tasks('tasks','list','--quiet')

def kubelet_ident(pid,s):
    birth,exe,h=process_identity(pid)
    require(exe==s['kubelet_executable'] and h==s['kubelet_sha256'],'wrong kubelet process')
    fd=os.open('/proc/'+str(pid)+'/exe',os.O_RDONLY)
    try:
        version=execute(fd,['kubelet','--version']).decode().strip()
    finally:os.close(fd)
    require(version==s['kubelet_version'],'wrong kubelet binary version')
    # A CLI override takes precedence over the authenticated effective configz.
    # Return only the endpoint, never the kubelet command line.
    args=(P('/proc')/str(pid)/'cmdline').read_bytes().split(b'\0'); endpoints=[]
    for i,arg in enumerate(args):
        if arg==b'--container-runtime-endpoint':endpoints.append(args[i+1].decode())
        if arg.startswith(b'--container-runtime-endpoint='):endpoints.append(arg.split(b'=',1)[1].decode())
    require(not endpoints or endpoints==[s['cri_endpoint']],'conflicting kubelet CRI endpoint override')
    return birth,exe,h,version

def collect(req):
    s=req['policy'];kpid=req['kubeletPID'];target=req['targetPodUID'];live=req['livePodUID']
    require(kpid>1 and target!=live,'invalid requested identities')
    boot=lambda:P('/proc/sys/kernel/random/boot_id').read_text().strip()
    boot_before=boot()
    require(boot_before==req['bootID'] and req['effectiveEndpoint']==s['cri_endpoint'],'capture is not on the original Node/boot/endpoint')
    socket_path=P(s['cri_endpoint'].removeprefix('unix://'))
    require(str(socket_path.resolve(strict=True))==s['resolved_socket'],'wrong resolved CRI socket')
    before_k=staged('kubelet_identity',kubelet_ident,kpid,s)
    before_peer=staged('cri_peer',peer,s['resolved_socket'])
    require(before_peer['executable']==s['runtime_executable'] and before_peer['sha256']==s['runtime_sha256'],'unapproved OCI runtime server')
    crictl=staged('cli_identity',checked_binary,req['crictl']['path'],req['crictl']['sha256'])
    try:
        ctr=staged('cli_identity',checked_binary,req['ctr']['path'],req['ctr']['sha256'])
        try:
            rt,tasks=staged('runtime_inventory',runtime_inventory,crictl,ctr,s)
            kernel=staged('kernel_inventory',kernel_scan)
            rt2,tasks2=staged('runtime_inventory',runtime_inventory,crictl,ctr,s)
        finally:os.close(ctr)
    finally:os.close(crictl)
    # Require the target and the live control to be stable over the whole scan.
    def relevant(runtime,ts):
        cs=[(c['id'],c['sandbox_id'],c['state'],c['id'] in ts) for c in runtime['containers'] if c['pod_uid'] in (target,live)]
        ss=[(v['id'],v['state']) for v in runtime['sandboxes'] if v['pod_uid'] in (target,live)]
        return sorted(cs),sorted(ss)
    require(relevant(rt,tasks)==relevant(rt2,tasks2),'target or live positive control changed during kernel scan')
    candidates=[c for c in rt['containers'] if c['pod_uid']==live and c['state']==1 and c['id'] in tasks]
    require(candidates,'original live control has no running container')
    control=sorted(candidates,key=lambda c:c['id'])[0]
    after_peer=staged('cri_peer',peer,s['resolved_socket'])
    after_k=staged('kubelet_identity',kubelet_ident,kpid,s)
    boot_after=boot()
    require(before_peer==after_peer and before_k==after_k and boot_before==boot_after and str(socket_path.resolve(strict=True))==s['resolved_socket'],'runtime identity changed during scan')
    identity=dict(observed_identity=s,peer_before=before_peer,peer_after=after_peer,cri_name='containerd',cri_api='v1',cri_version=s['runtime_version'],task_list_exit=0,task_ids=tasks)
    proc=os.getpid()
    return dict(**kernel,boot_before=boot_before,boot_after=boot_after,self_pid=proc,self_ns=namespaces(proc),init_ns=namespaces(1),kubelet_ns=namespaces(kpid),
                kubelet=dict(pid=kpid,birth_before=str(before_k[0]),birth_after=str(after_k[0]),exe=before_k[1],exe_sha256=before_k[2],version=before_k[3],endpoint=s['cri_endpoint'],resolved_socket=s['resolved_socket']),
                runtime=rt,live=dict(uid=live,container_id=control['id'],sandbox_id=control['sandbox_id']),runtime_identity=identity)

if __name__=='__main__':
    try:print(json.dumps(collect(json.load(sys.stdin)),separators=(',',':')))
    except CaptureFailure as err:
        print(str(err),file=sys.stderr)
        sys.exit(1)
    except (KeyError,ValueError,subprocess.SubprocessError,OSError):
        print('capture:source_contract_failed',file=sys.stderr)
        sys.exit(1)
