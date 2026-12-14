"""Windows deployment management. All paths are relative to this checkout."""
from pathlib import Path
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
import webbrowser
import urllib.request

import psutil

ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)
sys.path.insert(0, str(ROOT))
from cbb.kali import ssh_base
from cbb.cli import exclusive

WORK = ROOT / 'work'
WORK.mkdir(exist_ok=True)
PY = str(ROOT / '.venv/Scripts/python.exe')
PS = ['powershell.exe','-NoProfile','-ExecutionPolicy','Bypass','-File']
URL = 'http://127.0.0.1:8765'
CONFIG = ROOT / 'sensor-agent-data/agent.json'
DOCKER = Path(os.environ['LOCALAPPDATA']) / 'Programs/DockerDesktop/resources/bin'
os.environ['PATH'] = str(DOCKER) + os.pathsep + os.environ['PATH']
os.environ['PSModulePath'] = os.path.expandvars(r'%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules;%ProgramFiles%\WindowsPowerShell\Modules')

def fetch(base, endpoint='/health/ready'):
    try:
        with urllib.request.urlopen(base+endpoint,timeout=3) as response:
            return json.load(response)
    except (OSError, ValueError):
        return {}

def running():
    remote = fetch(URL,'/api/v1/status')
    if not remote:
        return False
    with sqlite3.connect('file:data/cbb.sqlite3?mode=ro',uri=True) as db:
        saved = db.execute("SELECT value FROM configuration WHERE id='deployment'").fetchone()
    if not saved or json.loads(saved[0])['id'] != remote.get('deployment_id'):
        raise RuntimeError('Port 8765 belongs to a different deployment.')
    return True

def background(name, args):
    with (WORK/(name+'.err')).open('ab') as err:
        return subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                stderr=err,creationflags=subprocess.CREATE_NO_WINDOW)

def project_processes(module):
    for proc in psutil.process_iter():
        try:
            if proc.name().lower() != 'python.exe' or Path(proc.cwd()) != ROOT:
                continue
            args=proc.cmdline()
            if module in args and ('serve' in args if module=='cbb.cli' else str(CONFIG) in args):
                yield proc
        except (psutil.Error,OSError):
            continue

def collector():
    if not CONFIG.exists():
        print('Windows collector needs enrollment.')
        return
    if not running():
        raise RuntimeError('Start the Windows dashboard first.')
    cfg=json.loads(CONFIG.read_text(encoding='utf-8-sig'))
    if cfg.get('server_signing_key') != fetch(URL,'/api/v1/status').get('public_key'):
        raise RuntimeError('Collector signing key does not match this deployment.')
    if not list(project_processes('cbb.agent')):
        stop=CONFIG.parent/'collector.stop'
        stop.unlink(missing_ok=True)
        background('collector',[PY,'-m','cbb.agent','--config',str(CONFIG),'--stop-file',str(stop),'run'])

def capture():
    settings = ROOT / 'sensor-data/native-capture.json'
    if not settings.exists() or not CONFIG.exists() or settings.with_name('sensor.lock').exists():
        return
    adapter = json.loads(settings.read_text(encoding='utf-8-sig'))['interface']
    settings.with_name('capture.stop').unlink(missing_ok=True)
    background('capture', PS + ['scripts/start-suricata-windows.ps1','-InterfaceAlias',adapter,'-Seconds','7500'])


def bridge(stop=False):
    if not (WORK/'kali-ssh').exists() or not (WORK/'kali-known-hosts').exists():
        print('Kali bridge needs a key and a pinned host.')
        return
    args,target=ssh_base(ROOT)
    args += ['-N','-R','127.0.0.1:18767:127.0.0.1:8765',target]
    for proc in psutil.process_iter():
        try:
            if proc.name().lower()=='ssh.exe' and proc.cmdline()[1:]==args[1:]:
                if stop:
                    proc.terminate()
                return
        except psutil.Error:
            continue
    if not stop:
        probe=subprocess.run(ssh_base(ROOT)[0]+[target,'curl -fsS --max-time 3 http://127.0.0.1:18767/api/v1/status'],capture_output=True,timeout=12)
        if probe.returncode==0:
            if json.loads(probe.stdout)['deployment_id']!=fetch(URL,'/api/v1/status')['deployment_id']:
                raise RuntimeError('Unexpected guest bridge destination')
            print('Kali already connected.')
            return
        child=background('kali',args)
        time.sleep(2)
        if child.poll() is not None:
            raise RuntimeError('Check work/kali.err and the VMware guest address.')

def docker(stop=False):
    if not Path('.env').is_file():
        print('Docker requires initial setup via Start-Docker.cmd.')
        return
    cmd=['docker','compose']
    if stop:
        if subprocess.run(['docker','info'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=12).returncode:
            print('Docker engine unavailable.')
            return
        subprocess.run(cmd+['stop'],check=True,timeout=100)
        return
    if subprocess.run(['docker','info'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=12).returncode:
        subprocess.run(['docker','desktop','start','--timeout','120'],check=True,timeout=130)
    subprocess.run(cmd+['up','-d','--wait','--wait-timeout','100'],check=True,timeout=240)
    print('Docker',fetch('http://localhost:8766').get('status','unavailable'))

def stop():
    if running():
        owned=[p for p in project_processes('cbb.cli') if '--stop-file' in p.cmdline() and 'data' in p.cmdline()]
        if not owned:
            raise RuntimeError('The running backend was launched outside this manager. Use its Ctrl+C.')
        Path('sensor-data').mkdir(exist_ok=True)
        Path('sensor-data/capture.stop').touch()
        if CONFIG.exists():
            (CONFIG.parent/'collector.stop').touch()
        Path('data/backend.stop').touch()
        _,alive=psutil.wait_procs(owned+list(project_processes('cbb.agent')),timeout=75)
        if alive:
            raise RuntimeError('Shutdown pending. Processes left intact.')
    bridge(stop=True)
    if shutil.which("docker"):
        docker(stop=True)

def health():
    for base in [URL,'http://localhost:8766']:
        print(base,fetch(base).get('status','unavailable'), 'setup required' if fetch(base,'/api/v1/status').get('setup_required') else '')
    if Path('data/cbb.sqlite3').exists():
        with sqlite3.connect('file:data/cbb.sqlite3?mode=ro',uri=True) as db:
            for name,state,age,health_json in db.execute("SELECT name,state,(julianday('now')-julianday(last_heartbeat))*86400,health FROM collectors WHERE state='ACTIVE'"):
                info=json.loads(health_json)
                print(name,'online' if age is not None and 0<=age<=90 else 'stale',info.get('spool',{}),'errors',list(info.get('errors',{})))
    status=Path('sensor-data/sensor-status.json')
    if status.exists():
        print('Suricata',json.loads(status.read_text()).get('state'))
    if not running() or fetch(URL).get('status')!='ready':
        raise RuntimeError('Windows server unavailable.')

def start():
    subprocess.run([PY,'-m','pip','check'],check=True)
    was_running = running()
    if not was_running:
        if not Path('data/keys/signing.pem').exists():
            if Path('data/cbb.sqlite3').exists():
                raise RuntimeError('Existing database has no signing key. Restore the matching key before startup.')
            subprocess.run(PS+['scripts/protect-windows-keys.ps1'],check=True)
            subprocess.run([PY,'-m','cbb.cli','--data','data','init'],check=True,stdout=subprocess.DEVNULL)
        if not Path('web/dist/index.html').exists():
            raise RuntimeError('Run Setup-Cyber-Black-Box.cmd to build the dashboard.')
        child=background('backend',PS+['scripts/start.ps1','-NoBrowser'])
        for _ in range(90):
            if child.poll() is not None:
                raise RuntimeError('Startup failed. Check work/backend.err.')
            if fetch(URL).get('status')=='ready' and running():
                break
            time.sleep(1)
        else:
            raise RuntimeError('Backend readiness timed out.')
    if was_running:
        capture()
    for fn in (collector,bridge,docker):
        try:
            fn()
        except Exception as error:
            print(fn.__name__,'unavailable:',error)
    health()
    if '--quiet' not in sys.argv:
        webbrowser.open(URL+'/#overview')
        bootstrap=Path('data/keys/bootstrap.token')
        if bootstrap.exists():
            subprocess.Popen(['notepad.exe',str(bootstrap.resolve())])

def demo():
    import tempfile
    from scripts._isolated_runtime import clean_environment
    import threading
    with tempfile.TemporaryDirectory(prefix='cbb-demo-') as temp:
        args=[PY,'-m','cbb.cli','--data',temp]
        env=clean_environment()
        env['CBB_PUBLIC_URL']='http://127.0.0.1:8799'
        result=subprocess.check_output(args+['demo'],env=env)
        login=json.loads(result)
        import tkinter as tk
        dialog=tk.Tk()
        dialog.title('Temporary synthetic demo login')
        tk.Label(dialog,text='Temporary account: '+login['username']).pack()
        field=tk.Entry(dialog,width=48)
        field.insert(0,login['password'])
        field.pack()
        tk.Button(dialog,text='Continue',command=dialog.destroy).pack()
        dialog.mainloop()
        def open_demo():
            for _ in range(45):
                if fetch(env['CBB_PUBLIC_URL']).get('status')=='ready':
                    webbrowser.open(env['CBB_PUBLIC_URL'])
                    return
                time.sleep(1)
        threading.Thread(target=open_demo,daemon=True).start()
        subprocess.run(args+['serve','--port','8799'],check=True,env=env)

if __name__=='__main__':
    action=sys.argv[1]
    if action=='demo':
        demo()
    else:
        with exclusive(WORK/'manager'):
            if action in ('stop','restart'):
                stop()
            if action in ('start','restart'):
                start()
            elif action in ('collector','bridge','docker','health'):
                {'collector':collector,'bridge':bridge,'docker':docker,'health':health}[action]()
