"""Exercise receipt admission against frozen files and an isolated test verifier."""
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import socket
import subprocess
import sys
import tempfile
import termios
import time

deployer = Path(sys.argv[1]).resolve()
assert json.loads(subprocess.check_output([deployer, 'receipt-schema'])) == json.loads(Path('protocol/deployment-observation-v1.schema.json').read_text())
temporary_root = Path(os.environ.get('WROS_TEST_TMP', '.tmp')).resolve()
temporary_root.mkdir(mode=0o700, exist_ok=True)
with tempfile.TemporaryDirectory(dir=temporary_root, prefix='receipt-observation-') as temporary:
    root = Path(temporary)
    for name in ('bundle', 'policies', 'scratch', 'state', 'cgroup', 'tools'):
        (root / name).mkdir(mode=0o700)
    module = b'\x00asm\x01\x00\x00\x00'
    (root / 'bundle/main.wasm').write_bytes(module)
    digest = hashlib.sha256(module).hexdigest()
    (root / 'bundle/deployment.xml').write_text(f'<deployment id="app"><vm id="app" module="main.wasm" sha256="{digest}" policy="main.policy" vm-policy="vm.policy" recommendations="recommendations.xml" uid="10001" gid="10001" memory-bytes="67108864" pids="8"/></deployment>')
    (root / 'bundle/recommendations.xml').write_text('<recommendations><interface name="type.describe" expose="deny"/></recommendations>')
    (root / 'policies/main.policy').write_text('state_dir=/state-primary\n')
    (root / 'policies/vm.policy').write_text('state_dir=/state-secondary\n')
    verifier = root / 'tools/cosign'
    verifier.write_text('#!/bin/sh\nexit 0\n')
    verifier.chmod(0o700)
    # The supervisor probes --version as an unprivileged user via a retained fd.
    runtime = root / 'tools/runtime'
    runtime.write_text('#!/bin/sh\n'
                       '[ "$*" = "--log-color disable --version" ] || exit 1\n'
                       'echo "* ROSv2 robot-scene host (independent; runtime authority defaults to zero)"\n')
    runtime.chmod(0o755)

    def attempt(expected, answer, policy='c' * 64):
        master, slave = pty.openpty()
        attrs = termios.tcgetattr(slave)
        attrs[1] &= ~termios.OPOST
        attrs[3] &= ~termios.ECHO
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        reader, writer = socket.socketpair()
        command = [str(deployer), 'authorize', str(root / 'bundle/deployment.xml'), '--policy-root', str(root / 'policies'),
                   '--cosign', str(root / 'tools/cosign'), '--scratch-directory', str(root / 'scratch'), '--runtime', str(root / 'tools/runtime'),
                   '--cgroup-parent', str(root / 'cgroup'), '--state-directory', str(root / 'state'),
                   '--receipt-fd', str(writer.fileno()), '--receipt-operation', '01234567-89ab-4cde-8fab-0123456789ab',
                   '--receipt-bundle-digest', 'f' * 64, '--receipt-policy-digest', policy, '--receipt-module', 'main:app=' + expected]
        process = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave, pass_fds=(writer.fileno(),))
        os.close(slave)
        writer.close()
        data, terminal, sent = bytearray(), bytearray(), False
        deadline = time.monotonic() + 15
        try:
            while time.monotonic() < deadline:
                for fd in select.select([master, reader], [], [], .2)[0]:
                    try:
                        chunk = fd.recv(8192) if fd is reader else os.read(fd, 8192)
                    except OSError:
                        chunk = b''
                    if fd is reader:
                        data.extend(chunk)
                        if b'"phase":"awaiting_approval"' in data and answer and not sent:
                            os.write(master, answer)
                            sent = True
                    else:
                        terminal.extend(chunk)
                if process.poll() is not None:
                    break
            if process.poll() is None:
                raise TimeoutError(terminal.decode(errors='replace'))
            while True:
                chunk = reader.recv(8192)
                if not chunk:
                    break
                data.extend(chunk)
            return process.returncode, [json.loads(line) for line in data.splitlines()], terminal.decode(errors='replace')
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            reader.close()
            os.close(master)

    code, events, log = attempt('0' * 64, None)
    assert code != 0 and [event['phase'] for event in events] == ['failed_recoverable'], log
    assert events[0]['modules'] == []
    code, events, log = attempt(digest, b'cancel\n')
    assert code != 0 and [event['phase'] for event in events] == ['awaiting_approval', 'permission_plan', 'failed_recoverable'], log
    assert events[0]['modules'] == [{'role': 'main', 'name': 'app', 'sha256': digest}]
    assert events[0]['permission_count'] == 1 and events[1]['permission_index'] == 0
    assert events[1]['permission'] == {'vm': 'app', 'name': 'type.describe', 'allowed': False, 'previous_allowed': None}
    assert events[1]['policy_sha256'] is None and events[1]['modules'] == events[0]['modules']
    if os.environ.get('WROS_PRINT_RECEIPTS') == '1':
        print(json.dumps(events[0], separators=(',', ':')))
    code, events, log = attempt(digest, b'deny\nconfirm\n')
    assert code != 0 and [event['phase'] for event in events] == ['awaiting_approval', 'permission_plan', 'failed_recoverable'], log
    assert 'effective local policy differs' in log
    assert all(event['phase'] not in ('deploying', 'running', 'stopped') for event in events)
    master, slave = pty.openpty()
    attrs = termios.tcgetattr(slave); attrs[1] &= ~termios.OPOST; attrs[3] &= ~termios.ECHO; termios.tcsetattr(slave, termios.TCSANOW, attrs)
    command = [str(deployer), 'authorize', str(root / 'bundle/deployment.xml'), '--policy-root', str(root / 'policies'),
               '--cosign', str(root / 'tools/cosign'), '--scratch-directory', str(root / 'scratch'), '--runtime', str(root / 'tools/runtime'),
               '--cgroup-parent', str(root / 'cgroup'), '--state-directory', str(root / 'state'), '--receipt-policy-preview']
    proc = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave)
    os.close(slave); os.write(master, b'deny\nconfirm\n'); text = bytearray(); deadline = time.monotonic() + 15
    try:
        while time.monotonic() < deadline:
            if select.select([master], [], [], .2)[0]:
                try: text.extend(os.read(master, 8192))
                except OSError: break
            if proc.poll() is not None: break
        assert proc.wait(timeout=2) == 0, text.decode(errors='replace')
    finally:
        if proc.poll() is None: proc.kill(); proc.wait()
        os.close(master)
    match = re.search(rb'PLAN_POLICY_SHA256=([0-9a-f]{64})', text)
    assert match and not (root / 'state/approval').exists(), text.decode(errors='replace')
    code, events, log = attempt(digest, b'deny\nconfirm\nauthorize app\n', match.group(1).decode())
    assert code != 0 and [event['phase'] for event in events] == ['awaiting_approval', 'permission_plan', 'failed_recoverable'], log
    assert 'effective local policy differs' not in log and 'Type "authorize app"' in log
    print('receipt CLI: frozen digest, cancel, and policy mismatch passed')
