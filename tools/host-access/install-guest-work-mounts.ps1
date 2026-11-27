# Ordinary host operator: install only the approved work-directory mount helper.
# No privilege changes, key copies, or broad disk mounts.
[CmdletBinding()]
param([ValidateSet('mount','status','unmount')][string]$Action='mount',
      [ValidateSet('all','windows-host','laptop')][string]$Target='all',
      [string]$CageExe='')
$ErrorActionPreference='Stop'
if(-not $CageExe){$CageExe=Join-Path $PSScriptRoot '..\..\_output\windows-amd64\app\resources\cage.exe'}
$source=[IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'guest\cage_host_mount.py'))
$payload=@{source=[Convert]::ToBase64String($source);action=$Action;target=$Target}
$encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($payload|ConvertTo-Json -Compress)))
$bootstrap=@'
import base64,json,pathlib,os,stat,sys,subprocess
v=json.loads(base64.b64decode(sys.stdin.buffer.read(65536)))
if v['action'] not in ('mount','status','unmount') or v['target'] not in ('all','windows-host','laptop'): raise RuntimeError('invalid mount action')
p=pathlib.Path.home()/'.local/bin/cage_host_mount.py'
d=base64.b64decode(v['source'],validate=True)
compile(d,str(p),'exec')
s=p.parent.lstat()
if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o022: raise RuntimeError('unsafe tool directory')
if p.exists() or p.is_symlink():
 s=p.lstat()
 if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o022 or p.read_bytes()!=d: raise RuntimeError('existing tool differs; preserve it')
elif v['action']=='mount':
 with open(p,'xb',opener=lambda path,flags:os.open(path,flags|os.O_NOFOLLOW,0o700)) as f: f.write(d)
else: raise RuntimeError('mount helper not installed')
sys.exit(subprocess.call(['/usr/bin/python3','-I',str(p),v['action'],v['target']],stdin=subprocess.DEVNULL))
'@
$encoded | & $CageExe run /usr/bin/python3 -I -c $bootstrap
if($LASTEXITCODE -ne 0){throw 'Guest work-directory operation failed; inspect the reported state before retrying.'}
