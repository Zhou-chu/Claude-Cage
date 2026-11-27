#!/usr/bin/env python3
"""Mount the two approved cageops work directories through existing pinned SSH.

Run as the Cage guest user, beside cage_host_mcp.py. No sudo, direct tailnet
route, password fallback, broad disk share, or private key copying is used.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path, PureWindowsPath
import stat
import subprocess
import sys
import tempfile

_spec = importlib.util.spec_from_file_location(
    "_cage_mount_mcp", Path(__file__).absolute().with_name("cage_host_mcp.py"))
mcp = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = mcp
_spec.loader.exec_module(mcp)
host = mcp.host

TARGETS = ("windows-host", "laptop")
WORK = "cage-work"
HEADER = "# Managed Cage work-directory mount; do not edit.\n"
PREPARE = r"""
$i=[Security.Principal.WindowsIdentity]::GetCurrent()
$p=New-Object Security.Principal.WindowsPrincipal($i)
if ($i.IsSystem -or $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or ($i.Name -split '\\')[-1] -ine 'cageops') { throw 'Standard cageops required' }
$homeItem=Get-Item -LiteralPath $env:USERPROFILE -Force -ErrorAction Stop
if (-not $homeItem.PSIsContainer -or ($homeItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe profile directory' }
$d=Join-Path $homeItem.FullName 'cage-work'
if (-not (Test-Path -LiteralPath $d)) { $null=New-Item -ItemType Directory -Path $d -ErrorAction Stop }
$item=Get-Item -LiteralPath $d -Force -ErrorAction Stop
if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe work directory' }
[pscustomobject]@{Directory=$item.FullName;Computer=$env:COMPUTERNAME;User=$i.Name}|ConvertTo-Json -Compress
"""


def directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        raise host.ClientError("unsafe local directory: " + str(path))


def config_text(config, config_path):
    args = host.ssh_arguments(config, config_path)
    # Reuse the same validated routing and identity options as MCP. The final
    # seven arguments are -i file -p port -l user host (not remote commands).
    if args[:3] != ["/usr/bin/ssh", "-F", "/dev/null"] or args[-7::2][:3] != ["-i", "-p", "-l"]:
        raise host.ClientError("unexpected SSH argument layout")
    options = args[3:-7]
    if len(options) % 2 or any(x != "-o" for x in options[::2]):
        raise host.ClientError("unexpected SSH options")
    values = [x.replace("=", " ", 1) for x in options[1::2]]
    values.extend(("HostName " + config.host, "User " + config.ssh_user,
                   "Port " + str(config.ssh_port), "IdentityFile " + host.ssh_option_path(config.identity_file),
                   "ServerAliveInterval 15", "ServerAliveCountMax 2"))
    return (HEADER + "Host cage-work\n" + "\n".join("    " + x for x in values) + "\n").encode()


def store_managed(path, contents):
    if path.exists() or path.is_symlink():
        if host.private_read(str(path)) != contents:
            raise host.ClientError("existing mount SSH configuration differs; preserve it")
        return
    with open(path, "xb", opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW, 0o600)) as stream:
        stream.write(contents)


def mount_info(path):
    # Do not stat a disconnected FUSE filesystem to inspect its mount state.
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        left, sep, right = line.partition(" - ")
        if sep and left.split()[4] == str(path).replace(" ", r"\040"):
            return right.split()[:2]
    return None


def prepare(alias, config, path):
    if config.ssh_user != "cageops":
        raise host.ClientError("work mounts require the cageops account")
    proof = mcp.run_ssh(config, path, mcp.remote_command(PREPARE, "powershell"), 45, alias)
    if proof["execution_outcome"] != "succeeded":
        raise host.ClientError(alias + ": remote work-directory preparation did not succeed; no retry")
    result = json.loads(proof["stdout"])
    if not result["Directory"].lower().endswith("\\cage-work"):
        raise host.ClientError("unexpected remote directory")
    return result


def mount(alias, home, config_path):
    config = mcp.load_target(config_path)
    root = home / "Remote"
    directory(root)
    point = root / alias
    fsname = "cage-work-" + alias
    current = mount_info(point)
    if current is not None:
        if current != ["fuse.sshfs", fsname]:
            raise host.ClientError("another filesystem occupies " + str(point))
        return {"alias": alias, "mount": str(point), "already_mounted": True}
    directory(point)
    if any(point.iterdir()):
        raise host.ClientError("local mount directory is not empty")
    remote = prepare(alias, config, config_path)
    windows_path = PureWindowsPath(remote["Directory"])
    if not windows_path.is_absolute() or len(windows_path.drive) != 2 or windows_path.drive[1] != ":" or ".." in windows_path.parts or windows_path.name.lower() != WORK:
        raise host.ClientError("remote work directory is not a local absolute Windows path")
    source = "cage-work:/" + windows_path.as_posix()
    path = home / ".config/cage-host" / ("mount-" + alias + ".ssh")
    store_managed(path, config_text(config, config_path))
    with tempfile.TemporaryFile() as diagnostic:
        result = subprocess.run(["/usr/local/bin/sshfs", "-F", str(path),
                                 "-o", "idmap=user,default_permissions,fsname=" + fsname, source, str(point)],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=diagnostic, timeout=45)
        if result.returncode != 0:
            raise host.ClientError(alias + ": SSHFS failed; no retry")
    if mount_info(point) != ["fuse.sshfs", fsname]:
        raise host.ClientError("SSHFS did not establish the expected mount")
    return {"alias": alias, "mount": str(point), "remote": remote}


def bookmark(home, points):
    root = home / ".config/gtk-3.0"
    directory(root)
    path = root / "bookmarks"
    old = b""
    if path.exists() or path.is_symlink():
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022 or st.st_size > 65536:
            raise host.ClientError("unsafe existing GTK bookmarks")
        old = path.read_bytes()
    result = old
    for point in points:
        uri = point.as_uri().encode()
        if not any(line.split(b" ", 1)[0] == uri for line in result.splitlines()):
            if result and not result.endswith(b"\n"):
                result += b"\n"
            result += uri + b" " + point.name.encode() + b"\n"
    if result == old:
        return
    fd, name = tempfile.mkstemp(prefix=".cage-bookmarks-", dir=root)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(result)
        if (path.read_bytes() if path.exists() else b"") != old or path.is_symlink():
            raise host.ClientError("bookmarks changed; preserve external update")
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("mount", "status", "unmount"))
    parser.add_argument("target", choices=("all",) + TARGETS, default="all", nargs="?")
    args = parser.parse_args()
    mcp.require_posix()
    home = Path.home()
    selected = TARGETS if args.target == "all" else (args.target,)
    paths = mcp.target_paths(host.DEFAULT_CONFIG, mcp.DEFAULT_TARGETS)
    results = []
    for alias in selected:
        point = home / "Remote" / alias
        if args.action == "mount":
            if alias not in paths:
                raise host.ClientError("target not registered: " + alias)
            results.append(mount(alias, home, paths[alias]))
        else:
            current = mount_info(point)
            if args.action == "unmount" and current is not None:
                if current != ["fuse.sshfs", "cage-work-" + alias]:
                    raise host.ClientError("not an expected Cage SSHFS mount")
                subprocess.run(["/usr/bin/fusermount3", "-u", str(point)], check=True, timeout=20)
                current = mount_info(point)
            results.append({"alias": alias, "mount": str(point), "mounted": current is not None})
    if args.action == "mount":
        bookmark(home, [home / "Remote" / alias for alias in selected])
    print(json.dumps(results))


if __name__ == "__main__":
    try:
        main()
    except (host.ClientError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print("Cage mount operation failed: " + str(exc), file=sys.stderr)
        sys.exit(2)
