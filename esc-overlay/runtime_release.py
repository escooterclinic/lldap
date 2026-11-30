#!/usr/bin/python3 -I
"""Stage a reviewed runtime beside the running release, swap the wrapper to it, and roll back.

The fork artifact is never rebuilt here: the new release carries the SAME artifact bytes and the
same deployment contract, plus the runtime modules shipped beside this file. The only path the
running service reads that changes is /usr/bin/lldap, and only by one rename(2). Both releases
stay receipt-owned, so the previous one is the rollback target."""
import importlib.util
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).absolute().parent
_spec = importlib.util.spec_from_file_location('lldap_rebaseline', HERE / 'rebaseline.py')
rebaseline = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rebaseline)
activate = rebaseline.activate
runtime = rebaseline.runtime

RELEASES = Path('/opt/lldap-esc/releases')
RELEASE_FILES = ('lldap', 'runtime.py', 'divert_runtime.py', 'deployment.json')
RUNTIME_FILES = {'runtime.py': 0o555, 'divert_runtime.py': 0o555}


def wrapper_source(release):
    """Byte-identical to the wrapper prepare.py writes for a package-diversion bundle."""
    return ('#!/usr/bin/python3 -I\nimport runpy\nrunpy.run_path(' +
            repr(str(release / 'divert_runtime.py')) + ", run_name='__main__')\n").encode()


def wrapper_release(wrapper, releases=RELEASES):
    data = wrapper.read_bytes()
    pattern = rb"runpy\.run_path\('(" + re.escape(str(releases).encode()) + rb"/[0-9a-f]{64})/"
    match = re.search(pattern, data)
    release = Path(match.group(1).decode()) if match else None
    if release is None or data != wrapper_source(release):
        raise RuntimeError('Wrapper is not an owned release wrapper')
    return release


def current_release(receipt, wrapper, releases):
    files = receipt['files']
    if str(wrapper) not in files:
        raise RuntimeError('Receipt must own the wrapper')
    release = wrapper_release(wrapper, releases)
    if any(str(release / name) not in files for name in RELEASE_FILES):
        raise RuntimeError('Receipt must own the running release')
    if receipt.get('release', str(release)) != str(release):
        raise RuntimeError('Receipt release disagrees with wrapper')
    return release


def release_name(artifact_sha, deployment, sources):
    identity = {'artifact_sha256': artifact_sha, 'deployment_sha256': activate.sha(deployment)}
    identity |= {name: activate.sha(data) for name, data in sources.items()}
    return activate.sha(json.dumps(identity, sort_keys=True).encode())


def read_sources(source, owner_uid, trust_root):
    sources = {}
    for name in RUNTIME_FILES:
        rebaseline.require_owned(source / name, owner_uid, trust_root)
        sources[name] = (source / name).read_bytes()
    return sources


def require_root(owner_uid, trust_root, receipt_path):
    if os.geteuid() != 0:
        raise RuntimeError('Only the root deployment owner may upgrade the runtime')
    rebaseline.require_owned(receipt_path, owner_uid, trust_root)


def stage(new, contents, receipt_path, receipt, owner_uid):
    os.mkdir(new, 0o755)
    try:
        for name, (data, mode) in contents.items():
            receipt['files'][str(new / name)] = activate.create_owned(new / name, data, mode)
            activate.save_receipt(receipt_path, receipt)
    except BaseException:
        unstage(new, receipt_path, receipt, owner_uid)
        raise


def unstage(new, receipt_path, receipt, owner_uid):
    for name in RELEASE_FILES:
        record = receipt['files'].pop(str(new / name), None)
        if record is not None:
            activate.remove_owned(new / name, record, owner_uid)
        elif (new / name).exists():
            raise RuntimeError(f'Unrecorded staged file left in place: {new / name}')
    os.rmdir(new)
    activate.save_receipt(receipt_path, receipt)


def staged_selection(new, options):
    """Prove the STAGED runtime bytes select the fork before anything points at them."""
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location('lldap_staged_contract', new / 'runtime.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module.select_binary(new, options['package'], options['package_version'](),
                                owner_uid=options['owner_uid'], vendor_unit=options['vendor_unit'],
                                trust_root=options['trust_root'], dropin_dirs=options['dropin_dirs'])[1]


def swap(wrapper, release, receipt_path, receipt, event):
    """Point the wrapper at release with a single rename; undo it if the receipt is not saved."""
    descriptor, name = tempfile.mkstemp(prefix='.lldap-wrapper-', dir=wrapper.parent)
    staged, original = Path(name), Path(name + '.original')
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(wrapper_source(release))
            stream.flush()
            os.fchmod(stream.fileno(), 0o555)
            os.fsync(stream.fileno())
        os.link(wrapper, original)
        receipt['files'][str(wrapper)] = activate.identity(staged)
        receipt['release'] = str(release)
        receipt.setdefault('runtime_upgrades', []).append(event)
        replace_and_save(wrapper, staged, original, receipt_path, receipt)
    finally:
        staged.unlink(missing_ok=True)
        original.unlink(missing_ok=True)
        rebaseline.sync_directory(wrapper.parent)


def replace_and_save(wrapper, staged, original, receipt_path, receipt):
    try:
        os.replace(staged, wrapper)
        rebaseline.sync_directory(wrapper.parent)
        activate.save_receipt(receipt_path, receipt)
    except BaseException:
        if json.loads(receipt_path.read_bytes()) != receipt:
            os.replace(original, wrapper)
        raise


def check_release(old, artifact_sha, deployment_sha):
    deployment = (old / 'deployment.json').read_bytes()
    if activate.sha(deployment) != deployment_sha:
        raise RuntimeError('Expected deployment digest does not match deployment.json')
    config = json.loads(deployment)
    if config.get('artifact_sha256') != artifact_sha or runtime.digest(old / 'lldap') != artifact_sha:
        raise RuntimeError('Release artifact digest mismatch')
    return deployment


def upgrade_runtime(receipt_path, artifact_sha, deployment_sha, *, source=HERE, wrapper=activate.PACKAGE,
                    releases=RELEASES, package=activate.DIVERTED, vendor_unit=rebaseline.VENDOR_UNIT,
                    dropin_dirs=runtime.DROPIN_DIRS, trust_root=Path('/'), owner_uid=0,
                    package_version=rebaseline.installed_version, diversion_owned=activate.diversion_owned):
    require_root(owner_uid, trust_root, receipt_path)
    options = {'package': package, 'vendor_unit': vendor_unit, 'dropin_dirs': dropin_dirs,
               'trust_root': trust_root, 'owner_uid': owner_uid, 'package_version': package_version}
    with rebaseline.locked_directory(receipt_path.parent):
        receipt = rebaseline.read_receipt(receipt_path, owner_uid, trust_root)
        moves = receipt.pop('_device_moves', {})
        if not diversion_owned():
            raise RuntimeError('Exact LOCAL diversion is required')
        old = current_release(receipt, wrapper, releases)
        deployment = check_release(old, artifact_sha, deployment_sha)
        sources = read_sources(source, owner_uid, trust_root)
        new = releases / release_name(artifact_sha, deployment, sources)
        if new == old:
            raise RuntimeError('Runtime is already current')
        if os.path.lexists(new):
            raise RuntimeError(f'Staged release already exists: {new}')
        selection = stage_and_prove(new, old, deployment, sources, receipt_path, receipt, options)
        event = {'operation': 'upgrade', 'from_release': str(old), 'to_release': str(new),
                 'artifact_sha256': artifact_sha, 'deployment_sha256': deployment_sha,
                 'runtime_sha256': activate.sha(sources['runtime.py']),
                 'divert_runtime_sha256': activate.sha(sources['divert_runtime.py']),
                 'utc': datetime.now(timezone.utc).isoformat(), 'device_renumbered': moves}
        try:
            swap(wrapper, new, receipt_path, receipt, event)
        except BaseException:
            if wrapper_release(wrapper, releases) == old:
                unstage(new, receipt_path, json.loads(receipt_path.read_bytes()), owner_uid)
            raise
        return {'from_release': str(old), 'to_release': str(new), 'selection': selection}


def stage_and_prove(new, old, deployment, sources, receipt_path, receipt, options):
    contents = {'lldap': ((old / 'lldap').read_bytes(), 0o555), 'deployment.json': (deployment, 0o444)}
    contents |= {name: (sources[name], mode) for name, mode in RUNTIME_FILES.items()}
    stage(new, contents, receipt_path, receipt, options['owner_uid'])
    try:
        selection = staged_selection(new, options)
        if selection.get('selection') != 'reviewed_fork':
            raise RuntimeError(f'Staged runtime does not select the reviewed fork: {selection}')
    except BaseException:
        unstage(new, receipt_path, receipt, options['owner_uid'])
        raise
    return selection


def rollback_target(receipt, current):
    events = receipt.get('runtime_upgrades') or [{}]
    last = events[-1]
    if last.get('operation') != 'upgrade' or last.get('to_release') != str(current):
        raise RuntimeError('No recorded runtime upgrade to roll back')
    return Path(last['from_release'])


def rollback_runtime(receipt_path, *, wrapper=activate.PACKAGE, releases=RELEASES, trust_root=Path('/'),
                     owner_uid=0, diversion_owned=activate.diversion_owned):
    require_root(owner_uid, trust_root, receipt_path)
    with rebaseline.locked_directory(receipt_path.parent):
        receipt = rebaseline.read_receipt(receipt_path, owner_uid, trust_root)
        moves = receipt.pop('_device_moves', {})
        if not diversion_owned():
            raise RuntimeError('Exact LOCAL diversion is required')
        current = current_release(receipt, wrapper, releases)
        target = rollback_target(receipt, current)
        if any(str(target / name) not in receipt['files'] for name in RELEASE_FILES):
            raise RuntimeError('Receipt no longer owns the previous release')
        config = json.loads((target / 'deployment.json').read_bytes())
        if runtime.digest(target / 'lldap') != config.get('artifact_sha256'):
            raise RuntimeError('Release artifact digest mismatch')
        event = {'operation': 'rollback', 'from_release': str(current), 'to_release': str(target),
                 'utc': datetime.now(timezone.utc).isoformat(), 'device_renumbered': moves}
        swap(wrapper, target, receipt_path, receipt, event)
        return {'from_release': str(current), 'to_release': str(target)}
