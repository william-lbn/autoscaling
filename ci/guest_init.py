"""Check the final Guest OCI userspace used by the controller's root-disk init command."""

from copy import copy
from io import BytesIO
import os
from pathlib import Path
import posixpath
import shutil
import subprocess
import tarfile
import tempfile


# pkg/neonvm/controllers/vm_controller.go supplies `sh -c` with these applets.
ROOT_DISK_INIT = ("sh", "mv", "chown", "sysctl")
ARTIFACTS = frozenset({"disk.qcow2", "vmlinuz"})
MAX_OUTER_BYTES = 64 << 20
MAX_OUTER_ENTRIES = 32768


class GuestInit:
    def __init__(self, config):
        env = config.get("config", {}).get("Env") or []
        if not isinstance(env, list) or not all(isinstance(entry, str) for entry in env):
            raise ValueError("Guest root-disk init image environment is malformed")
        paths = [entry[5:] for entry in env if entry.startswith("PATH=")]
        if len(paths) != 1 or any(not item.startswith("/") for item in paths[0].split(":")):
            raise ValueError("Guest root-disk init requires one explicit absolute OCI PATH")
        self.path = paths[0]
        self.files = {}

    def observe(self, name, member, stream, layer):
        if name == "." or name in ARTIFACTS:
            return
        if name in layer or len(layer) >= MAX_OUTER_ENTRIES:
            raise ValueError(f"Ambiguous or oversized Guest init userspace entry: {name}")
        if member.isfile():
            layer.bytes += member.size
            if layer.bytes > MAX_OUTER_BYTES:
                raise ValueError("Guest init userspace exceeds its archive readback bound")
            with stream.extractfile(member) as file:
                data = file.read()
        else:
            data = None
        header = copy(member)
        header.name = name
        layer[name] = (header, data)

    def add_layer(self, layer):
        additions = {}
        hidden = set()
        for name, entry in layer.items():
            parent, base = posixpath.split(name)
            if base.startswith(".wh."):
                if not entry[0].isfile() or entry[0].size != 0:
                    raise ValueError(f"Invalid Guest init whiteout: {name}")
                target = parent if base == ".wh..wh..opq" else posixpath.join(parent, base[4:])
                hidden.add((target, base != ".wh..wh..opq"))
                continue
            if not entry[0].isdir():
                hidden.add((name, False))
            additions[name] = entry
        for target, include_exact in hidden:
            prefix = target + "/" if target else ""
            for previous in tuple(self.files):
                if previous.startswith(prefix) or include_exact and previous == target:
                    del self.files[previous]
        self.files.update(additions)
        if len(self.files) > MAX_OUTER_ENTRIES or sum(len(data or b"") for _, data in self.files.values()) > MAX_OUTER_BYTES:
            raise ValueError("Guest init userspace exceeds its final readback bound")

    def resolve(self, name):
        for _ in range(40):
            components = name.split("/")
            for index, _ in enumerate(components, 1):
                prefix = "/".join(components[:index])
                entry = self.files.get(prefix)
                if entry is None or not (entry[0].issym() or entry[0].islnk()):
                    continue
                member = entry[0]
                parent = posixpath.dirname(prefix) if member.issym() else ""
                target = posixpath.join("/", parent, member.linkname, *components[index:])
                name = posixpath.normpath(target).lstrip("/")
                break
            else:
                return self.files.get(name)
        raise ValueError(f"Guest init userspace has a cyclic link: {name}")

    def verify(self):
        for command in ROOT_DISK_INIT:
            for folder in self.path.split(":"):
                resolved = self.resolve(posixpath.normpath(posixpath.join(folder, command)).lstrip("/"))
                if resolved and resolved[0].isfile() and resolved[0].mode & 0o111 and resolved[0].size:
                    break
            else:
                raise ValueError(f"Final Guest OCI root-disk init cannot execute {command} via its PATH")
        with tempfile.TemporaryDirectory(prefix="neon-guest-init-userspace-") as directory:
            root = Path(directory)
            root.chmod(0o755)
            # Only the outer userspace is materialized. Disk and kernel payloads are never copied here.
            with tempfile.TemporaryFile() as payload:
                with tarfile.open(fileobj=payload, mode="w:") as archive:
                    for name, (source, data) in sorted(self.files.items(), key=lambda item: item[1][0].islnk()):
                        header = copy(source)
                        if header.issym():
                            parent = "/" + posixpath.dirname(name)
                            target = posixpath.normpath(posixpath.join(parent, header.linkname))
                            header.linkname = posixpath.relpath(target, parent)
                        if header.isfile() or header.isdir() or header.issym() or header.islnk():
                            archive.addfile(header, BytesIO(data) if data is not None else None)
                payload.seek(0)
                with tarfile.open(fileobj=payload, mode="r:") as archive:
                    previous_umask = os.umask(0o022)
                    try:
                        archive.extractall(root, filter=outer_extract_filter)
                    finally:
                        os.umask(previous_umask)
            run_native_init(root, self.path)
        return {"protocol_version": 1, "commands": list(ROOT_DISK_INIT), "outer_userspace_executed": True}


class InitLayer(dict):
    def __init__(self):
        super().__init__()
        self.bytes = 0


def outer_extract_filter(member, destination):
    entry = tarfile.data_filter(member, destination)
    if entry.isdir():
        entry = entry.replace(mode=member.mode & 0o777)
    return entry


def run_native_init(root, path):
    helper = shutil.which("chroot")
    if helper is None:
        raise ValueError("The Linux Guest release verifier requires chroot")
    privilege = [] if os.geteuid() == 0 else ["sudo", "-n"]
    try:
        subprocess.run(privilege + ["unshare", "--mount", "--net", "--propagation", "private", "env", f"PATH={path}",
            helper, "--userspec=65534:65534", str(root), "sh", "-ec",
            'for tool do command -v "$tool"; "$tool" --help; done', "guest-init-check", *ROOT_DISK_INIT[1:]],
            check=True, timeout=15, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except subprocess.CalledProcessError as error:
        raise ValueError(f"Final Guest OCI root-disk init could not execute the shell or an applet (exit {error.returncode})") from error
    except subprocess.TimeoutExpired as error:
        raise ValueError("Final Guest OCI root-disk init did not complete its bounded native execution") from error
