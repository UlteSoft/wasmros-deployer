"""Verify actual interpreter execution and supervised stop in an isolated cgroup."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import signal
import socket
import subprocess
import termios
import time
from deployment_review import terminal_run

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--fixture', type=Path, required=True)
parser.add_argument('--cgroup-parent', type=Path, required=True)
parser.add_argument('--preview-only', action='store_true')
args = parser.parse_args()
root, cgroup = args.fixture.resolve(), args.cgroup_parent.resolve()
deployer = root / 'tools/wros-deployer'
base = [str(root / 'bundle/deployment.xml'), '--policy-root', str(root / 'policies'),
        '--cosign', str(root / 'tools/cosign'), '--scratch-directory', str(root / 'scratch'),
        '--runtime', str(root / 'tools/uwvm2-ros'), '--cgroup-parent', str(cgroup),
        '--state-directory', str(root / 'state')]
status, output = terminal_run([str(deployer), 'authorize', *base, '--receipt-policy-preview'],
                              b'allow\nallow\nconfirm\n', timeout=60)
match = re.search(r'PLAN_POLICY_SHA256=([0-9a-f]{64})', output)
if status or not match: raise RuntimeError('policy preview failed: ' + output)
policy = match.group(1)
if args.preview_only:
    print('PLAN_POLICY_SHA256=' + policy)
    raise SystemExit(0)
digest = hashlib.sha256((root / 'bundle/main.wasm').read_bytes()).hexdigest()
master, slave = pty.openpty()
attrs = termios.tcgetattr(slave)
attrs[1] &= ~termios.OPOST
attrs[3] &= ~termios.ECHO
termios.tcsetattr(slave, termios.TCSANOW, attrs)
reader, writer = socket.socketpair()
command = [str(deployer), 'run', *base, '--receipt-fd', str(writer.fileno()),
           '--receipt-operation', '01234567-89ab-4cde-8fab-0123456789ab', '--receipt-bundle-digest', 'f'*64,
           '--receipt-policy-digest', policy, '--receipt-module', 'main:app='+digest]
process = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave, pass_fds=(writer.fileno(),))
os.close(slave)
writer.close()
terminal, pending, events = bytearray(), bytearray(), []
answered = stopping = False
deadline = time.monotonic() + 90
try:
    while time.monotonic() < deadline:
        for fd in select.select([master, reader], [], [], .2)[0]:
            try: chunk = fd.recv(8192) if fd is reader else os.read(fd, 8192)
            except OSError: chunk = b''
            if fd is not reader:
                terminal.extend(chunk)
                continue
            pending.extend(chunk)
            while b'\n' in pending:
                line, _, rest = pending.partition(b'\n')
                pending[:] = rest
                if not line: continue
                event = json.loads(line)
                events.append(event)
                if event['phase'] == 'awaiting_approval' and not answered:
                    os.write(master, b'allow\nallow\nconfirm\ndeploy app\n')
                    answered = True
                if event['phase'] == 'running' and not stopping:
                    os.kill(process.pid, signal.SIGTERM)
                    stopping = True
        if process.poll() is not None: break
    if process.poll() is None: raise TimeoutError('supervisor did not finish')
    if process.returncode != 0: raise RuntimeError(f'deployer exit {process.returncode}')
    phases = [event['phase'] for event in events]
    assert phases == ['awaiting_approval', 'permission_plan', 'permission_plan', 'permission', 'permission',
                      'deploying', 'running', 'stopped'], phases
    assert all(event['modules'] == [{'role':'main', 'name':'app', 'sha256':digest}] for event in events)
    assert all(event['policy_sha256'] == policy for event in events[3:])
    assert not (cgroup / 'wros-app').exists(), 'supervisor left its deployment cgroup behind'
    print(json.dumps({'main_sha256': digest, 'policy_sha256': policy, 'events': events}, separators=(',', ':')))
except Exception:
    print(terminal.decode(errors='replace'))
    print(json.dumps(events))
    raise
finally:
    if process.poll() is None:
        process.terminate()
        try: process.wait(timeout=10)
        except subprocess.TimeoutExpired: process.kill(); process.wait()
    reader.close()
    os.close(master)
