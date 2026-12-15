#!/usr/bin/env python3
"""Deploy a verified Web download in a pre-isolated Linux network namespace."""
import argparse
from contextlib import suppress
import hashlib
import io
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import tarfile
import time
import xml.etree.ElementTree as ET

from signed_wasm_libraries import declare_chain
from support.offline_lock import write_lock


FILES = ('release.tar', 'manifest.json', 'policy', 'trust-root.pem', 'state')
MODULES = (('main', 'example.chain.main'), ('leaf', 'example.chain.leaf'), ('calc', 'example.chain.bridge'))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def protected(path, *, directory=False):
    require(path.is_absolute() and path.resolve(strict=True) == path, f'Non-canonical path: {path}')
    for parent in (path, *path.parents):
        info = parent.lstat()
        require(info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022, f'Untrusted path: {parent}')
    info = path.lstat()
    if directory:
        require(stat.S_ISDIR(info.st_mode), f'Not a directory: {path}')
    else:
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, f'Not a unique regular file: {path}')
    return info


def read_export(directory, expected):
    info = protected(directory, directory=True)
    require(info.st_uid == os.geteuid() and not info.st_mode & 0o077, 'Export must be private to this account')
    require({entry.name for entry in directory.iterdir()} == {*FILES, 'SHA256SUMS'}, 'Unexpected export contents')
    data = {}
    for name in (*FILES, 'SHA256SUMS'):
        file = directory / name
        info = protected(file)
        limit = 4 * 1024**2 if name == 'release.tar' else 1024**2
        require(info.st_uid == os.geteuid() and not info.st_mode & 0o077 and 0 < info.st_size <= limit,
                f'Invalid export file: {name}')
        with os.fdopen(os.open(file, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as stream:
            data[name] = stream.read(limit + 1)
        require(len(data[name]) == info.st_size, f'Export file changed: {name}')
    require(sha(data['SHA256SUMS']) == expected, 'Export differs from the independently saved checksum digest')
    sums = ''.join(f'{sha(data[name])}  {name}\n' for name in FILES).encode()
    require(sums == data['SHA256SUMS'], 'Publication or original trust material changed')
    return data


def read_modules(data):
    archive, manifest = data['release.tar'], json.loads(data['manifest.json'])
    require(manifest['format'] == 'tar' and manifest['version'] == 1 and manifest['sha256'] == sha(archive)
            and manifest['bytes'] == len(archive) and len(manifest['files']) == len(MODULES), 'Download manifest differs')
    names = ['manifest.json', *(f'modules/{i}.wasm' for i in range(len(MODULES)))]
    payload, offset = [], 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:') as stream:
        for name in names:
            member = stream.next()
            require(member is not None and member.name == name and member.type == tarfile.REGTYPE and not member.linkname
                    and not member.pax_headers and member.offset == offset and member.offset_data == offset + 512
                    and 0 < member.size <= 1024**2, f'Unexpected archive member: {name}')
            payload.append(stream.extractfile(member).read())
            offset = member.offset_data + (member.size + 511) // 512 * 512
        require(archive[offset:] == bytes(1024), 'Unexpected data after the final library')
    require(json.loads(payload[0]) == {key: manifest[key] for key in ('version', 'resourceId', 'releaseId', 'files')},
            'Embedded release index differs from the download manifest')
    modules = {}
    for i, (name, module_id) in enumerate(MODULES):
        file, image = manifest['files'][i], payload[i + 1]
        require(file['name'] == name and file['role'] == ('preload' if i else 'main') and file['path'] == names[i + 1]
                and file['signedModuleId'] == module_id and file['sha256'] == sha(image) and file['bytes'] == len(image),
                f'Unexpected published module: {name}')
        modules[name] = image
    return manifest, modules


def prepare(root, data):
    policies, scratch = root / 'policies', root / 'scratch'
    for path in (policies, scratch):
        path.mkdir(mode=0o700)
    trust = policies / 'trust-root.pem'
    trust.write_bytes(data['trust-root.pem'])
    # Only relocate the two sandbox paths. Both verifiers start from the same
    # published trust snapshot and retain their own rollback state across attempts.
    source = data['policy']
    for field in (b'trust_root=/tmp/wsea-interop/root.pem\n', b'state_dir=/tmp/wsea-interop\n'):
        key = field.split(b'=')[0] + b'='
        require([line for line in source.splitlines(keepends=True) if line.startswith(key)] == [field],
                'Unexpected published WSEA filesystem input')
    for name in ('admission', 'runtime'):
        state = root / (name + '-state')
        state.mkdir(mode=0o700)
        (state / 'state').write_bytes(data['state'])
        policy = source.replace(b'trust_root=/tmp/wsea-interop/root.pem\n', b'trust_root=' + os.fsencode(trust) + b'\n')
        policy = policy.replace(b'state_dir=/tmp/wsea-interop\n', b'state_dir=' + os.fsencode(state) + b'\n')
        (policies / (name + '.policy')).write_bytes(policy)
    return policies, scratch


def prepare_bundle(bundle, data, modules, *, updated=False):
    bundle.mkdir(mode=0o700)
    declarations = {}
    for name, identity in MODULES:
        file = bundle / (name + '.wasm')
        file.write_bytes(modules[name])
        declarations[name] = {'module': file.name, 'module-id': identity, 'sha256': sha(modules[name]),
                              'policy': 'admission.policy', 'vm-policy': 'runtime.policy'}
    xml = bundle / 'deployment.xml'
    deployment = declare_chain(xml, declarations['main'], declarations['calc'], declarations['leaf'])
    if updated:
        # Only the deployment configuration changes. Keep the signed release intact.
        vm = deployment.find('vm')
        vm.set('memory-bytes', str(int(vm.get('memory-bytes')) + 1024**2))
        ET.ElementTree(deployment).write(xml)
    (bundle / 'manifest.json').write_bytes(data['manifest.json'])
    write_lock(xml, ['manifest.json', *(entry['module'] for entry in declarations.values())])
    return xml


def check_argv(argv, modules, policies):
    def args(option, count):
        return [argv[i+1:i+1+count] for i, value in enumerate(argv) if value == option]
    secured = args('--secure', 4)
    require(len(secured) == 3 and args('--runtime-int', 0) == [[]], 'Expected three interpreter signature checks')
    images = {}
    for (mode, image, policy, identity), (name, expected) in zip(secured, MODULES):
        require(mode == 'named-module' and identity == expected and policy == str(policies / 'runtime.policy'),
                f'Unexpected VM verification binding: {name}')
        require(Path(image).read_bytes() == modules[name], f'Staged image differs from browser download: {name}')
        images[name] = image
    require(args('--wasm-preload-library', 2) == [[images['leaf'], 'leaf'], [images['calc'], 'calc']]
            and argv[-2:] == ['--run', images['main']], 'Runtime did not request the transitive preload order')
    return ['leaf', 'calc']


def state(path):
    payload = path.read_bytes()
    xml, checksum = payload.rsplit(b'\n<!--', 1)
    require(checksum == sha(xml).encode() + b'-->\n', 'Deployment journal checksum differs')
    return ET.fromstring(xml)


def check_generations(record, attempt, previous, candidate, *, active, committed):
    old, new = record.find('previous'), record.find('candidate')
    require(record.get('target') == 'chain' and record.get('attempt') == str(attempt)
            and record.get('active_generation') == str(active) and record.get('committed_generation') == str(committed)
            and old.get('generation') == ('1' if previous else '0') and old.get('bundle_digest') == previous
            and new.get('generation') == ('2' if previous else '1') and new.get('bundle_digest') == candidate
            and all(step.get('bundle_digest') == candidate for step in record.findall('transition')),
            f'Wrong deployment generation or digest on attempt {attempt}')


def pause_runtime(process, runtime):
    children = Path(f'/proc/{process.pid}/task/{process.pid}/children')
    try:
        candidates = children.read_text().split()
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return None
    for child in candidates:
        proc = Path('/proc') / child
        try:
            if not (proc / 'exe').samefile(runtime):
                continue
            argv = (proc / 'cmdline').read_bytes().rstrip(b'\0').split(b'\0')
            if b'--run' not in argv:  # Ignore preflight's runtime --version probe.
                continue
            # Stop only this VM. The deployer must be free to persist observe
            # after spawn, but cannot finish and remove the staged files yet.
            handle = os.pidfd_open(int(child))
            try:
                if child not in children.read_text().split() or not (proc / 'exe').samefile(runtime):
                    continue
                signal.pidfd_send_signal(handle, signal.SIGSTOP)
            finally:
                os.close(handle)
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
        require((proc / 'exe').samefile(runtime) and (proc / 'cmdline').read_bytes().rstrip(b'\0').split(b'\0') == argv,
                'Runtime exited or changed during capture')
        return [os.fsdecode(item) for item in argv[1:]]
    return None


def deploy(command, root, tools, modules, policies, attempt, digest, previous=''):
    interrupt = attempt == 2
    approval = command[command.index('--confirm-manifest') + 1].removeprefix('chain=')
    audit_path = root / f'audit-{attempt}.json'
    journal = policies / '.wros-deployments/target-chain.xml'
    argv = None
    with (root / f'deploy-{attempt}.log').open('xb') as log:
        proc = subprocess.Popen([*command, '--audit-output', audit_path], cwd=root, stdin=subprocess.DEVNULL,
                                stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
                                env={'PATH': '/usr/bin:/bin', 'TMPDIR': str(root / 'scratch'), 'LC_ALL': 'C'})
        try:
            deadline = time.monotonic() + 180
            while proc.poll() is None:
                if time.monotonic() >= deadline:
                    raise TimeoutError('Deployment timed out')
                if argv is None:
                    argv = pause_runtime(proc, tools['vm'])
                    if argv:
                        check_argv(argv, modules, policies)
                        attestation = argv.index('--ros-scene-deployer-attestation')
                        require('--require-deployer-attestation' in argv and argv[attestation + 3] == approval
                                and argv[attestation + 4] == sha(modules['main']), 'Incorrect VM attestation binding')
                        (root / f'vm-argv-{attempt}.json').write_text(json.dumps(argv) + '\n')
                        if not interrupt:
                            os.killpg(proc.pid, signal.SIGCONT)
                if interrupt and argv:
                    current = state(journal)
                    if current.get('attempt') == str(attempt) and current.findall('transition')[-1].get('stage') == 'observe':
                        os.killpg(proc.pid, signal.SIGKILL)
                        require(proc.wait(timeout=10) == -signal.SIGKILL, 'Could not interrupt this deployment')
                        stopped = state(journal)
                        check_generations(stopped, attempt, previous, digest, active=2, committed=1)
                        last = stopped.findall('transition')[-1]
                        require(last.get('stage') == 'observe' and last.get('outcome') == 'pending',
                                'Deployment committed before interruption')
                        (root / 'interrupted.xml').write_bytes(journal.read_bytes())
                        return
                time.sleep(0.001 if argv is None or interrupt else 0.02)
        finally:
            if proc.poll() is None:
                with suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=10)
    require(not interrupt and proc.returncode == 0 and argv is not None,
            f'No verified VM launch and successful deployment; inspect deploy-{attempt}.log')
    audit, current = json.loads(audit_path.read_bytes()), state(journal)
    vm, = audit['vms']
    require(audit['schema'] == 'wros-deploy/2' and audit['status'] == 'PASS' and audit['stage'] == 'complete'
            and audit['deployment_id'] == 'chain' and audit['deployer_attestation_enforced']
            and audit['approval_sha256'] == approval
            and audit['runtime_sha256'] == sha(tools['vm'].read_bytes())
            and audit['manifest_sha256'] == digest == sha(command[2].read_bytes())
            and audit['cgroup']['memory_max'] > 0 and audit['cgroup']['memory_swap_max'] == 0 and vm['seccomp_enforced']
            and vm['libraries_count'] == 2 and vm['permissions_count'] == 0 and vm['unassessed_count'] == 0
            and vm['exit_code'] == 0 and vm['wasm_sha256'] == sha(modules['main']) and vm['engine'] == 'interpreter',
            'Native audit disagrees with the admitted deployment')
    steps = current.findall('transition')
    generation = 1 if attempt == 1 else 2
    check_generations(current, attempt, previous, digest, active=generation, committed=generation)
    require([step.get('stage') for step in steps] == ['plan', 'prepare', 'validate', 'activate', 'observe', 'commit']
            and all(step.get('outcome') == 'success' for step in steps),
            'Native deployment did not commit the verified closure')


def admit(xml, root, policies, scratch, tools, modules, log):
    arguments = [xml, '--policy-root', policies, '--cosign', tools['cosign'], '--scratch-directory', scratch, '--runtime', tools['vm']]
    digest = sha(xml.read_bytes())
    verification = subprocess.run([tools['deployer'], 'verify', *arguments], cwd=root, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180,
                                  env={'PATH': '/usr/bin:/bin', 'TMPDIR': str(scratch), 'LC_ALL': 'C'})
    (root / log).write_bytes(verification.stdout)
    require(verification.returncode == 0, f'Native WSEA admission failed; inspect {log}')
    preview, = [json.loads(line[8:]) for line in verification.stdout.splitlines() if line.startswith(b'VM argv ')]
    order = check_argv(preview, modules, policies)
    # The isolated fixture pins the reviewed inputs separately from the XML
    # digest used for generation tracking in the deployment journal.
    command = [tools['deployer'], 'deploy', *arguments, '--max-risk', '0']
    approval = subprocess.run([*command, '--print-approval'], cwd=root, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180,
                              env={'PATH': '/usr/bin:/bin', 'TMPDIR': str(scratch), 'LC_ALL': 'C'})
    with (root / log).open('ab') as stream:
        stream.write(approval.stdout)
    pins = re.findall(rb'^APPROVAL (chain=[0-9a-f]{64})$', approval.stdout, re.MULTILINE)
    require(approval.returncode == 0 and len(pins) == 1, f'Approval preview failed; inspect {log}')
    command.extend(['--confirm-manifest', pins[0].decode('ascii')])
    return command, digest, order


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('input', 'output', 'deployer', 'vm', 'cosign'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('expected', 'deployer', 'vm', 'cosign'):
        parser.add_argument('--' + name + '-sha256', required=True)
    parser.add_argument('--interrupt', action='store_true', help='Interrupt a second real activation and verify recovery on the next deploy')
    args = parser.parse_args()
    os.umask(0o077)
    require([name for _, name in socket.if_nameindex()] == ['lo']
            and not Path('/proc/self/net/route').read_text().splitlines()[1:], 'Use an isolated loopback-only network namespace')
    data = read_export(args.input, args.expected_sha256)
    manifest, modules = read_modules(data)
    root = args.output
    protected(root.parent, directory=True)
    require(root.is_absolute() and root.resolve() == root and args.input not in root.parents
            and not re.search(r'[\x00-\x1f]', str(root)), 'Invalid private output path')
    root.mkdir(mode=0o700)
    tools, digests = {}, {}
    for name in ('deployer', 'vm', 'cosign'):
        tool = getattr(args, name)
        info = protected(tool)
        require(0 < info.st_size <= 512 * 1024**2 and not info.st_mode & 0o6000 and os.access(tool, os.X_OK),
                f'Expected a protected executable: {name}')
        with tool.open('rb') as source:
            require(source.read(4) == b'\x7fELF', 'Actual ELF tools required')
            source.seek(0)
            digests[name] = hashlib.file_digest(source, 'sha256').hexdigest()
        require(digests[name] == getattr(args, name + '_sha256'), f'Unexpected {name} digest')
        tools[name] = tool
    policies, scratch = prepare(root, data)
    xml = prepare_bundle(root / 'bundle', data, modules)
    command, digest, order = admit(xml, root, policies, scratch, tools, modules, 'verify.log')
    deploy(command, root, tools, modules, policies, 1, digest)
    updated = None
    if args.interrupt:
        next_xml = prepare_bundle(root / 'bundle-2', data, modules, updated=True)
        command, updated, _ = admit(next_xml, root, policies, scratch, tools, modules, 'verify-2.log')
        require(updated != digest, 'The two deployment configurations must be distinct')
        deploy(command, root, tools, modules, policies, 2, updated, digest)
        deploy(command, root, tools, modules, policies, 3, updated, digest)
        interrupted = state(policies / '.wros-deployments/receipt-chain-2.xml')
        check_generations(interrupted, 2, digest, updated, active=1, committed=1)
        steps = interrupted.findall('transition')
        recovery = interrupted.find('recovery')
        require([(step.get('stage'), step.get('outcome')) for step in steps[-2:]] == [('observe', 'failed'), ('recover', 'success')]
                and recovery is not None and recovery.get('reason') == 'interrupted' and recovery.get('failed_stage') == 'observe'
                and recovery.get('restored_generation') == '1' and recovery.get('restored_bundle_digest') == digest,
                'Recovery did not restore the previous committed deployment')
    result = dict(releaseId=manifest['releaseId'], archiveSha256=manifest['sha256'], exportSha256=args.expected_sha256,
                  tools=digests, network=os.readlink('/proc/self/ns/net'), deploymentSha256=digest,
                  preloads=order, recovery='restored_and_redeployed' if args.interrupt else 'not_run')
    if updated:
        result['updatedDeploymentSha256'] = updated
    (root / 'result.json').write_text(json.dumps(result) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    main()
