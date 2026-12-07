import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('node_probe',Path(__file__).with_name('probe.py'));p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)

class Capture(unittest.TestCase):
    def test_kernel_read_is_complete_or_errors(self):
        value=p.kernel_scan()
        self.assertEqual(value['mount']['fs_type'],'cgroup2')
        self.assertIn(os.getpid(),value['proc_enumerated'])
        self.assertEqual(sorted(value['proc_enumerated']),sorted(v['pid'] for v in value['processes']))

    def test_peer_is_kernel_reported_process(self):
        with tempfile.TemporaryDirectory() as td,socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
            path=td+'/test.sock';sock.bind(path);sock.listen(2)
            if os.geteuid()!=0:
                with self.assertRaises(ValueError):p.peer(path)
                return
            peer=p.peer(path)
            self.assertEqual(peer['pid'],os.getpid())
            self.assertEqual(peer['socket_inode'],os.stat(path).st_ino)
            self.assertEqual(peer['start_ticks'],p.process_identity(os.getpid())[0])
            self.assertEqual(peer['sha256'],p.process_identity(os.getpid())[2])

    def test_native_tool_digest_and_symlink(self):
        path=Path('/usr/bin/true').resolve()
        with path.open('rb') as f:sha=p.file_hash(f)
        fd=p.checked_binary(str(path),sha)
        try:self.assertEqual(p.execute(fd,['true']),b'')
        finally:os.close(fd)
        with self.assertRaises(ValueError):p.checked_binary(str(path),'0'*64)
        with tempfile.TemporaryDirectory() as td:
            link=Path(td)/'alias';link.symlink_to(path)
            with self.assertRaises(ValueError):p.checked_binary(str(link),sha)

    def test_cri_uses_one_approved_socket_for_all_native_reads(self):
        cid='1'*64;sid='2'*64
        config={'cri_endpoint':'unix:///run/test.sock','resolved_socket':'/run/test.sock','runtime_version':'2.3.7-k3s1'}
        version=b'RuntimeName: containerd\nRuntimeVersion: 2.3.7-k3s1\nRuntimeApiVersion: v1\n'
        def output(fd,argv):
            if fd==1:
                self.assertEqual(argv[1],'--runtime-endpoint=unix:///run/test.sock')
                if 'version' in argv:return version
                if 'ps' in argv:return json.dumps({'containers':[{'id':cid,'podSandboxId':sid,'state':'CONTAINER_RUNNING','labels':{'io.kubernetes.pod.uid':'pod'}}]}).encode()
                return json.dumps({'items':[{'id':sid,'metadata':{'uid':'pod'},'state':'SANDBOX_READY'}]}).encode()
            self.assertEqual(argv[1:5],['--address','/run/test.sock','--namespace','k8s.io'])
            return (cid+'\n').encode()
        with patch.object(p,'execute',output):
            rt,tasks=p.runtime_inventory(1,2,config)
            self.assertEqual(tasks,[cid]);self.assertEqual(rt['containers'][0]['state'],1);self.assertEqual(rt['sandboxes'][0]['state'],0)
            version=version.replace(b'RuntimeVersion: 2.',b'RuntimeVersion: v2.')
            rt,tasks=p.runtime_inventory(1,2,config)
            self.assertEqual(tasks,[cid]);self.assertEqual(rt['sandboxes'][0]['state'],0)
            accepted=version
            for old,new in ((b'containerd',b'other'),(b'v2.3.7-k3s1',b'v2.3.8-k3s1'),
                            (b'v2.3.7-k3s1',b'v2.3.7-k3s2'),(b'v2.3.7-k3s1',b'vv2.3.7-k3s1'),
                            (b'v1\n',b'v1alpha2\n')):
                version=accepted.replace(old,new)
                with self.subTest(version=version),self.assertRaisesRegex(p.CaptureFailure,'runtime_inventory:cri_version_not_bound'):
                    p.staged('runtime_inventory',p.runtime_inventory,1,2,config)

    def test_kernel_walk_error_is_preserved(self):
        def broken(root,onerror):onerror(PermissionError('incomplete'))
        with patch.object(p.os,'walk',broken):
            with self.assertRaises(PermissionError):p.kernel_scan()
            with self.assertRaisesRegex(p.CaptureFailure,'kernel_inventory:source_access_denied'):
                p.staged('kernel_inventory',p.kernel_scan)

    def test_kernel_source_disappeared_is_distinct(self):
        with patch.object(p,'kernel_scan',side_effect=FileNotFoundError('/proc/private')):
            with self.assertRaisesRegex(p.CaptureFailure,'^kernel_inventory:source_disappeared$'):
                p.staged('kernel_inventory',p.kernel_scan)

    def test_bad_runtime_id_cannot_be_adopted(self):
        for bad in ('','abc','a'*65,'X'*64,None):
            with self.subTest(bad=bad),self.assertRaises(ValueError):p.canonical_id(bad)

if __name__=='__main__':unittest.main()
