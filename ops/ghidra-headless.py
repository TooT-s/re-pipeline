#!/usr/bin/env python
"""bethington headless Ghidra MCP server — manual start/stop/status.

bethington's bridge is a pure MCP<->HTTP multiplexer: it has nothing to talk
to unless this server is running. There is no autostart by design (asked for
manual control), so run this when you want the ghidra-mcp tool surface.

    python ops/ghidra-headless.py start
    python ops/ghidra-headless.py status
    python ops/ghidra-headless.py stop

State is kept in .tmp/ghidra-headless.pid so stop/status work across shells.
"""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

GDIR = r'C:\Users\20484\tools\ghidra_12.2_PUBLIC'
JAVA = r'C:\Users\20484\tools\jdk-25\jdk-25.0.5+8\bin\java.exe'
JAR = (r'C:\Users\20484\AppData\Roaming\ghidra\ghidra_12.2_PUBLIC'
       r'\Extensions\GhidraMCP\lib\GhidraMCP-7.2.0.jar')
PROJ = r'C:\Users\20484\ghidra-mcp-proj'
PORT = 8089
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PIDFILE = os.path.join(ROOT, '.tmp', 'ghidra-headless.pid')
LOGFILE = os.path.join(ROOT, '.tmp', 'ghidra-headless.log')


def _classpath():
    jars = []
    for root, dirs, files in os.walk(os.path.join(GDIR, 'Ghidra')):
        if os.sep + 'Extensions' + os.sep in root + os.sep:
            continue
        for f in files:
            if f.endswith('.jar'):
                jars.append(os.path.join(root, f))
    return ';'.join([JAR] + jars), len(jars)


def _probe(timeout=2.0):
    """True when something answers the MCP health endpoint on PORT."""
    try:
        with urllib.request.urlopen(
                f'http://127.0.0.1:{PORT}/check_connection', timeout=timeout) as r:
            return json.loads(r.read().decode('utf-8', 'replace'))
    except Exception:
        return None


def _port_open(timeout=1.0):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect(('127.0.0.1', PORT))
        return True
    except Exception:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def _read_pid():
    try:
        with open(PIDFILE) as f:
            return int(f.read().strip())
    except Exception:
        return None


def _alive(pid):
    if not pid:
        return False
    try:
        out = subprocess.run(['tasklist', '/FI', f'PID eq {pid}', '/NH'],
                             capture_output=True, text=True, timeout=15).stdout
        return str(pid) in out
    except Exception:
        return False


def status():
    health = _probe()
    pid = _read_pid()
    print(f'port      : {PORT}  {"open" if _port_open() else "closed"}')
    print(f'pid file  : {PIDFILE}')
    print(f'pid       : {pid!r}  process {"running" if _alive(pid) else "not running"}')
    if health:
        print(f'health    : {json.dumps(health, ensure_ascii=False)}')
        try:
            with urllib.request.urlopen(
                    f'http://127.0.0.1:{PORT}/mcp/instance_info', timeout=3) as r:
                info = json.loads(r.read().decode('utf-8', 'replace'))
            print(f'endpoints : {info.get("endpoint_count")}')
            print(f'programs  : {info.get("programs")}')
        except Exception:
            pass
        return 0
    print('health    : (no answer — server down)')
    return 1


def start():
    if _probe():
        print(f'already running on :{PORT}')
        return status()
    cp, n = _classpath()
    os.makedirs(os.path.dirname(PIDFILE), exist_ok=True)
    os.makedirs(PROJ, exist_ok=True)
    log = open(LOGFILE, 'w', encoding='utf-8', errors='replace')
    cmd = [JAVA, '-cp', cp, 'com.xebyte.headless.GhidraMCPHeadlessServer',
           '--port', str(PORT), '--project', PROJ]
    p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT,
                         cwd=GDIR,
                         env={**os.environ, 'GHIDRA_INSTALL_DIR': GDIR,
                              'JAVA_HOME': os.path.dirname(os.path.dirname(JAVA))})
    with open(PIDFILE, 'w') as f:
        f.write(str(p.pid))
    print(f'started pid={p.pid}  classpath={n} jars  log={LOGFILE}')
    for i in range(45):
        time.sleep(2)
        if p.poll() is not None:
            print(f'server EXITED rc={p.returncode}; see {LOGFILE}')
            return 1
        if _probe():
            print(f'ready after {(i + 1) * 2}s')
            return status()
    print('timeout waiting for health endpoint')
    return 1


def _pid_on_port():
    """PID listening on PORT, via netstat. Covers a server started earlier
    without this script (no pid file)."""
    try:
        out = subprocess.run(['netstat', '-ano'], capture_output=True,
                             text=True, timeout=30).stdout
    except Exception:
        return None
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and f':{PORT}' in parts[1] and parts[3] == 'LISTENING':
            try:
                return int(parts[4])
            except ValueError:
                return None
    return None


def stop():
    pid = _read_pid()
    if not _alive(pid):
        pid = _pid_on_port()
        if pid:
            print(f'no pid file; found pid={pid} holding :{PORT}')
    stopped = False
    if _alive(pid):
        subprocess.run(['taskkill', '/PID', str(pid), '/F'],
                       capture_output=True, timeout=30)
        stopped = True
        print(f'killed pid={pid}')
    if not stopped:
        print('nothing to stop')
    try:
        os.remove(PIDFILE)
    except Exception:
        pass
    for _ in range(10):
        time.sleep(0.5)
        if not _port_open():
            break
    print('port now:', 'open' if _port_open() else 'closed')
    return 0


if __name__ == '__main__':
    action = sys.argv[1] if len(sys.argv) > 1 else 'status'
    fn = {'start': start, 'stop': stop, 'status': status}.get(action)
    if not fn:
        print(__doc__)
        sys.exit(2)
    sys.exit(fn())
