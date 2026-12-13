"""Create a short-lived signed main-module fixture for the real observation test.

Run as root in an isolated Linux test environment. Keep the authority directory
outside the fixture mounted into the target. This creates disposable keys only.
"""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
from support.offline_lock import write_lock

parser = argparse.ArgumentParser(description=__doc__)
for option in ('fixture', 'authority', 'vm-source', 'deployer', 'vm', 'cosign', 'wasm-as'):
    parser.add_argument('--' + option, type=Path, required=True)
args = parser.parse_args()
if os.geteuid() != 0:
    parser.error('fixture ownership and isolated workload UID require root')
root, authority, source = args.fixture.resolve(), args.authority.resolve(), args.vm_source.resolve()
if not root.is_dir() or any(root.iterdir()) or authority.exists() or root in authority.parents or authority in root.parents:
    parser.error('fixture must be an empty directory; authority must be a separate new directory')
os.umask(0o077)
os.chmod(root, 0o700)
for name in ('bundle', 'policies', 'scratch', 'state', 'tools'):
    (root / name).mkdir(mode=0o700)

support = source / 'test/0073.ros-tests/support/source/security_wsea/algorithm_matrix.py'
spec = importlib.util.spec_from_file_location('guest_observation_test_pki', support)
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)
ca = fixtures.Fixtures(authority).pki('guest-observation', family='ED25519')
shutil.copyfile(ca['root'], root / 'policies/root.pem')
for name, source_file in (('wros-deployer', args.deployer), ('uwvm2-ros', args.vm), ('cosign', args.cosign)):
    destination = root / 'tools' / name
    shutil.copyfile(source_file, destination)
    destination.chmod(0o755 if name == 'uwvm2-ros' else 0o700)

def run(*command):
    result = subprocess.run([str(value) for value in command], timeout=90,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        raise RuntimeError(f'{command[1]} failed: ' + result.stderr.decode(errors='replace'))

cosign = root / 'tools/cosign'
policy = root / 'policies/deployer.policy'
run(cosign, 'wasm', 'secure', 'policy-init', '--output', policy,
    '--state-dir', root / 'primary-state', '--trust-root', root / 'policies/root.pem',
    '--certificate', ca['certificate'], '--module-id', 'matrix.app', '--algorithms', 'Ed25519', '--capabilities', '1')
unsigned = authority / 'unsigned.wasm'
run(args.wasm_as, source / 'test/0073.ros-tests/guest_execution/main.wat', '-o', unsigned)
now = datetime.datetime.now(datetime.timezone.utc)
stamp = lambda seconds: (now + datetime.timedelta(seconds=seconds)).strftime('%Y-%m-%dT%H:%M:%SZ')
main = root / 'bundle/main.wasm'
run(cosign, 'wasm', 'secure', 'sign', unsigned, '--policy', policy, '--key', ca['key'],
    '--certificate', ca['certificate'], '--crl', ca['crl'], '--module-id', 'matrix.app',
    '--module-version', '1', '--algorithm', 'Ed25519', '--capabilities', '1',
    '--not-before', stamp(-60), '--not-after', stamp(21600), '--output', main)
run(cosign, 'wasm', 'secure', 'verify', main, '--policy', policy)
vm_state = root / 'vm-state'
vm_state.mkdir(mode=0o700)
(vm_state / 'state').write_text('UWVM-WSEA-STATE-1\n0 0 -\n')
(vm_state / 'state').chmod(0o600)
os.chown(vm_state, 10001, 10001)
os.chown(vm_state / 'state', 10001, 10001)
body = policy.read_text()
old, new = 'state_dir=' + str(root / 'primary-state'), 'state_dir=' + str(vm_state)
if body.count(old) != 1:
    raise RuntimeError('unexpected generated policy')
(root / 'policies/vm.policy').write_text(body.replace(old, new))
for path in (root / 'policies').iterdir(): path.chmod(0o644)
digest = hashlib.sha256(main.read_bytes()).hexdigest()
(root / 'bundle/recommendations.xml').write_text(
    '<recommendations><interface name="wasip1.clock_time_get" expose="allow"/>'
    '<wasip1-clock name="monotonic-clock" access="allow"/></recommendations>')
(root / 'bundle/deployment.xml').write_text(
    f'<deployment id="app"><vm id="app" module-id="matrix.app" module="main.wasm" sha256="{digest}" '
    'policy="deployer.policy" vm-policy="vm.policy" recommendations="recommendations.xml" '
    'engine="interpreter" uid="10001" gid="10001" memory-bytes="536870912" pids="16"/></deployment>')
write_lock(root / 'bundle/deployment.xml', ['main.wasm', 'recommendations.xml'])
print(json.dumps({'main_sha256': digest, 'not_after': stamp(21600)}))
