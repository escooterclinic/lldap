#!/usr/bin/python3 -I
"""Re-baseline an owned diversion after a packaging-only version change."""
import argparse
import fcntl
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

if __name__ == '__main__':
    sys.dont_write_bytecode = True  # The status CLI is read-only, including module loading.

HERE = Path(__file__).absolute().parent
spec = importlib.util.spec_from_file_location('lldap_activation', HERE / 'activate.py')
activate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(activate)
runtime = activate.contract
VENDOR_UNIT = Path('/usr/lib/systemd/system/lldap.service')


def installed_version():
    return activate.command('/usr/bin/dpkg-query', '-W', '-f', '${Version}', 'lldap')


def query_systemctl(*arguments):
    return activate.command('/usr/bin/systemctl', *arguments)


def require_owned(path, owner_uid, trust_root):
    if not path.is_absolute() or '..' in path.parts:
        raise RuntimeError(f'Untrusted path: {path}')
    runtime.trusted_ancestors(path, owner_uid, trust_root)
    if not runtime.owned_regular(path, owner_uid):
        raise RuntimeError(f'Untrusted regular file: {path}')


def read_receipt(path, owner_uid, trust_root):
    require_owned(path, owner_uid, trust_root)
    receipt = json.loads(path.read_bytes())
    if (not isinstance(receipt, dict) or receipt.get('format') != 'lldap-diversion-owner-v1'
            or not receipt.get('diversion_added') or not isinstance(receipt.get('files'), dict)
            or not isinstance(receipt.get('rebaselines', []), list)):
        raise RuntimeError('Invalid active diversion owner receipt')
    for name in receipt['files']:
        require_owned(Path(name), owner_uid, trust_root)
    moves = device_moves(receipt['files'])
    for record in receipt['files'].values():
        record['device'] = moves[record['device']]
    receipt['_device_moves'] = {str(old): new for old, new in moves.items() if old != new}
    return receipt


def without_device(record):
    return {key: value for key, value in record.items() if key != 'device'}


def device_moves(files):
    """st_dev is renumbered when a container remounts its datasets; inode/hash/mode/uid are not.

    Each recorded device must map to exactly one current device and no two recorded devices may
    merge, so a file can never silently move to another filesystem."""
    moves = {}
    for name, record in files.items():
        current = activate.identity(Path(name))
        if without_device(current) != without_device(record):
            raise RuntimeError(f'Receipt file identity mismatch: {name}')
        if moves.setdefault(record['device'], current['device']) != current['device']:
            raise RuntimeError(f'Receipt files split across filesystems: {name}')
    if len(set(moves.values())) != len(moves):
        raise RuntimeError('Receipt files from distinct filesystems now share one device')
    return moves


def deployment_path(receipt):
    files = receipt['files']
    candidates = [Path(name) for name in files if Path(name).name == 'deployment.json']
    if 'release' in receipt:  # Set by upgrade-runtime: the release the wrapper points at.
        candidates = [path for path in candidates if path.parent == Path(receipt['release'])]
    if len(candidates) != 1 or str(candidates[0].with_name('lldap')) not in files:
        raise RuntimeError('Receipt must own one deployment contract and its release artifact')
    return candidates[0]


def check_contract(deployment, previous, package, version, package_sha, options):
    config = json.loads(previous)
    if not isinstance(config, dict) or not config.get('baseline_package_version'):
        raise RuntimeError('Invalid deployment contract')
    if config['baseline_package_version'] == version:
        raise RuntimeError('Requested version is already the baseline')
    require_owned(package, options['owner_uid'], options['trust_root'])
    if runtime.digest(package) != package_sha or package_sha != config.get('baseline_sha256'):
        raise RuntimeError('Vendor package bytes must match both digests; a byte change requires a reviewed fork rebuild')
    artifact = deployment.with_name('lldap')
    if runtime.digest(artifact) != config['artifact_sha256']:
        raise RuntimeError('Release artifact digest mismatch')
    _, selection = runtime.select_binary(deployment.parent, package, version, **options)
    change = {'from': config['baseline_package_version'], 'to': version}
    if selection.get('selection') != 'reviewed_fork' or selection.get('package_version_change') != change:
        raise RuntimeError('Invalid deployment contract for version-only rebaseline')
    return config


@contextmanager
def locked_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_readonly(stream, data):
    stream.write(data)
    stream.flush()
    os.fchmod(stream.fileno(), 0o444)
    os.fsync(stream.fileno())


def keep_previous(backup, previous):
    descriptor = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            write_readonly(stream, previous)
    except BaseException:
        backup.unlink()
        raise


def replace_and_save(deployment, staged, original, receipt_path, receipt):
    try:
        os.replace(staged, deployment)
        sync_directory(deployment.parent)
        activate.save_receipt(receipt_path, receipt)
    except BaseException:
        # save_receipt can fail while syncing its directory, after the replace.
        if json.loads(receipt_path.read_bytes()) != receipt:
            os.replace(original, deployment)
        sync_directory(deployment.parent)
        raise


def persist(deployment, previous, updated, receipt_path, receipt):
    backup = deployment.with_name(f'deployment.json.{activate.sha(previous)}.prev')
    if os.path.lexists(backup):
        raise FileExistsError(f'Previous deployment backup already exists: {backup}')
    with tempfile.NamedTemporaryFile(prefix='.deployment-', dir=deployment.parent, delete=False) as stream:
        staged = Path(stream.name)
        original = staged.with_suffix('.original')
        try:
            write_readonly(stream, updated)
            os.link(deployment, original)
            publish(deployment, staged, original, backup, previous, receipt_path, receipt)
        finally:
            staged.unlink(missing_ok=True)
            original.unlink(missing_ok=True)
            sync_directory(deployment.parent)


def publish(deployment, staged, original, backup, previous, receipt_path, receipt):
    keep_previous(backup, previous)
    try:
        sync_directory(deployment.parent)
        receipt['files'][str(backup)] = activate.identity(backup)
        receipt['files'][str(deployment)] = activate.identity(staged)
        replace_and_save(deployment, staged, original, receipt_path, receipt)
    except BaseException:
        if runtime.digest(deployment) == activate.sha(previous):
            backup.unlink()
        raise


def validate_request(receipt, version, deployment_sha, package_version, diversion_owned):
    if not diversion_owned():
        raise RuntimeError('Exact LOCAL diversion is required')
    if package_version() != version:
        raise RuntimeError('Installed dpkg version does not match the requested version')
    deployment = deployment_path(receipt)
    previous = deployment.read_bytes()
    if activate.sha(previous) != deployment_sha:
        raise RuntimeError('Expected deployment digest does not match deployment.json')
    return deployment, previous


def rebaseline(receipt_path, version, package_sha, deployment_sha, *, package=activate.DIVERTED,
               vendor_unit=VENDOR_UNIT, dropin_dirs=runtime.DROPIN_DIRS, trust_root=Path('/'),
               owner_uid=0, package_version=installed_version, diversion_owned=activate.diversion_owned):
    if os.geteuid() != 0:
        raise RuntimeError('Only the root deployment owner may rebaseline')
    require_owned(receipt_path, owner_uid, trust_root)
    options = {'owner_uid': owner_uid, 'trust_root': trust_root,
               'vendor_unit': vendor_unit, 'dropin_dirs': dropin_dirs}
    with locked_directory(receipt_path.parent):
        receipt = read_receipt(receipt_path, owner_uid, trust_root)
        deployment, previous = validate_request(receipt, version, deployment_sha, package_version, diversion_owned)
        config = check_contract(deployment, previous, package, version, package_sha, options)
        update_contract(receipt_path, receipt, deployment, previous, config, version, package_sha)
        return runtime.select_binary(deployment.parent, package, version, **options)[1]


def update_contract(receipt_path, receipt, deployment, previous, config, version, package_sha):
    old_version = config['baseline_package_version']
    config['baseline_package_version'] = version
    updated = (json.dumps(config, sort_keys=True) + '\n').encode()
    receipt.setdefault('rebaselines', []).append({
        'from_version': old_version,
        'to_version': version,
        'previous_deployment_sha256': activate.sha(previous),
        'new_deployment_sha256': activate.sha(updated),
        'package_sha256': package_sha,
        'utc': datetime.now(timezone.utc).isoformat(),
        'device_renumbered': receipt.pop('_device_moves', {}),
    })
    persist(deployment, previous, updated, receipt_path, receipt)


def running_instances(release, package, systemctl, proc_root):
    listing = systemctl('list-units', '--type=service', '--all', '--plain', '--no-legend',
                        '--no-pager', 'lldap.service', 'lldap@*.service')
    instances = {}
    binaries = {str(release / 'lldap'): 'reviewed_fork', str(package): 'vendor'}
    for row in filter(str.strip, listing.splitlines()):
        unit = row.split()[0]
        if not re.fullmatch(r'lldap(?:@[^\s]+)?\.service', unit):
            continue
        pid = int(systemctl('show', '-p', 'MainPID', '--value', unit))
        if pid <= 0:
            continue
        try:
            executable = os.readlink(proc_root / str(pid) / 'exe')
        except OSError:
            executable = None
        instances[unit] = {'pid': pid, 'executable': executable,
                           'running': binaries.get(executable, 'unknown')}
    return instances


def status(release=None, *, package=activate.DIVERTED, vendor_unit=VENDOR_UNIT,
           dropin_dirs=runtime.DROPIN_DIRS, trust_root=Path('/'), owner_uid=0,
           package_version=installed_version, systemctl=query_systemctl, proc_root=Path('/proc')):
    report = {'package_version': None, 'baseline_package_version': None,
              'selection': None, 'instances': {}}
    try:
        report['package_version'] = package_version()
        release = release or load_runtime_release().wrapper_release(activate.PACKAGE)
        report['release'] = str(release)
        path = release / 'deployment.json'
        require_owned(path, owner_uid, trust_root)
        report['baseline_package_version'] = json.loads(path.read_bytes())['baseline_package_version']
        report['instances'] = running_instances(release, package, systemctl, proc_root)
        _, report['selection'] = runtime.select_binary(
            release, package, report['package_version'], owner_uid=owner_uid,
            vendor_unit=vendor_unit, trust_root=trust_root, dropin_dirs=dropin_dirs)
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError) as error:
        report['error'] = str(error)
        return report, 3
    healthy = (report['selection']['selection'] == 'reviewed_fork'
               and 'package_version_change' not in report['selection']
               and all(unit['running'] == 'reviewed_fork' for unit in report['instances'].values()))
    return report, 0 if healthy else 3


def load_runtime_release():
    loader = importlib.util.spec_from_file_location('lldap_runtime_release', HERE / 'runtime_release.py')
    module = importlib.util.module_from_spec(loader)
    loader.loader.exec_module(module)
    return module


RUNTIME_OPERATIONS = ('upgrade-runtime', 'upgrade-artifact')


def run_operation(args):
    release = load_runtime_release()
    if args.operation == 'upgrade-runtime':
        return release.upgrade_runtime(args.receipt, args.expected_artifact_sha256,
                                       args.expected_deployment_sha256)
    if args.operation == 'upgrade-artifact':
        return release.upgrade_artifact(args.receipt, args.artifact, args.expected_new_artifact_sha256,
                                        args.expected_artifact_sha256, args.expected_deployment_sha256)
    if args.operation == 'rollback-runtime':
        return release.rollback_runtime(args.receipt)
    return rebaseline(args.receipt, args.package_version, args.expected_package_sha256,
                      args.expected_deployment_sha256)


def exit_code(operation, report):
    if operation == 'rollback-runtime':
        return 0
    selection = report['selection'] if operation in RUNTIME_OPERATIONS else report
    return 0 if selection.get('selection') == 'reviewed_fork' else 3


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='operation', required=True)
    change = sub.add_parser('rebaseline')
    change.add_argument('--receipt', required=True, type=Path)
    change.add_argument('--package-version', required=True)
    change.add_argument('--expected-package-sha256', required=True)
    change.add_argument('--expected-deployment-sha256', required=True)
    probe = sub.add_parser('status')
    probe.add_argument('--release', type=Path, help='default: the release /usr/bin/lldap runs')
    upgrade = sub.add_parser('upgrade-runtime', help='stage this checkout\'s runtime beside the same artifact')
    upgrade.add_argument('--receipt', required=True, type=Path)
    upgrade.add_argument('--expected-artifact-sha256', required=True)
    upgrade.add_argument('--expected-deployment-sha256', required=True)
    binary = sub.add_parser('upgrade-artifact',
                            help='stage this checkout\'s runtime beside a NEW reviewed artifact')
    binary.add_argument('--receipt', required=True, type=Path)
    binary.add_argument('--artifact', required=True, type=Path)
    binary.add_argument('--expected-new-artifact-sha256', required=True)
    binary.add_argument('--expected-artifact-sha256', required=True)
    binary.add_argument('--expected-deployment-sha256', required=True)
    back = sub.add_parser('rollback-runtime', help='point the wrapper back at the previous release')
    back.add_argument('--receipt', required=True, type=Path)
    args = parser.parse_args()
    if args.operation == 'status':
        report, code = status(args.release)
    else:
        try:
            report = run_operation(args)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            raise SystemExit(str(error)) from None
        code = exit_code(args.operation, report)
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == '__main__':
    sys.exit(main())
