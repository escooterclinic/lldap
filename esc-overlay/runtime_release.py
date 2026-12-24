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
import stat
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
SWAP_OPERATIONS = ('upgrade', 'upgrade-artifact')  # Receipt events rollback-runtime may reverse.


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


def staged_already(new, contents, owner_uid):
    """Names already staged under this content digest: a rolled-back or interrupted release.

    Every one must be exactly the file this run would write; anything else is refused."""
    if not os.path.lexists(new):
        return frozenset()
    info = new.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner_uid or info.st_mode & 0o022:
        raise RuntimeError(f'Staged release is not an owned directory: {new}')
    present = {path.name for path in new.iterdir()} - {'__pycache__'}
    for name in sorted(present):
        if name not in contents or not same_file(new / name, *contents[name], owner_uid):
            raise RuntimeError(f'Staged release already exists and differs: {new / name}')
    return frozenset(present)


def same_file(path, data, mode, owner_uid):
    info = path.lstat()
    return (stat.S_ISREG(info.st_mode) and info.st_uid == owner_uid
            and stat.S_IMODE(info.st_mode) == mode and path.read_bytes() == data)


def stage(new, contents, receipt_path, receipt, owner_uid):
    """Stage what is missing; return the names that were there before this run."""
    kept = staged_already(new, contents, owner_uid)
    new.mkdir(exist_ok=True)
    os.chmod(new, 0o755)  # never the caller's umask: the service user must be able to enter
    try:
        for name, (data, mode) in contents.items():
            receipt['files'][str(new / name)] = (
                activate.identity(new / name) if name in kept
                else activate.create_owned(new / name, data, mode))
            activate.save_receipt(receipt_path, receipt)
    except BaseException:
        unstage(new, kept, receipt_path, receipt, owner_uid)
        raise
    return kept


def unstage(new, kept, receipt_path, receipt, owner_uid):
    """Remove only what this run staged; an earlier release may still be a rollback target.

    The receipt forgets the files before they go: one that names a missing file locks every command."""
    staged = [new / name for name in RELEASE_FILES if name not in kept]
    records = {path: receipt['files'].pop(str(path), None) for path in staged}
    activate.save_receipt(receipt_path, receipt)
    for path, record in records.items():
        if record is not None:
            activate.remove_owned(path, record, owner_uid)
    for path in staged:
        if path.exists():
            raise RuntimeError(f'Unrecorded staged file left in place: {path}')
    if not kept:
        os.rmdir(new)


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
        pending = {'wrapper': activate.identity(staged), 'release': str(release), 'event': event}
        activate.save_receipt(receipt_path, receipt | {'pending_switch': pending})
        replace_and_save(wrapper, staged, original, receipt_path, switched(receipt, wrapper, pending))
    finally:
        staged.unlink(missing_ok=True)
        original.unlink(missing_ok=True)
        rebaseline.sync_directory(wrapper.parent)


def switched(receipt, wrapper, pending):
    """The receipt after the wrapper was renamed to the pending release."""
    return receipt | {'files': receipt['files'] | {str(wrapper): pending['wrapper']},
                      'release': pending['release'],
                      'runtime_upgrades': [*receipt.get('runtime_upgrades', []), pending['event']]}


def settle_switch(receipt_path, wrapper):
    """Finish the receipt of a switch that lost power, by what the wrapper really is."""
    receipt = json.loads(receipt_path.read_bytes())
    if not isinstance(receipt, dict) or 'pending_switch' not in receipt:
        return
    pending = receipt.pop('pending_switch')
    current = rebaseline.without_device(activate.identity(wrapper))
    if current == rebaseline.without_device(pending['wrapper']):
        receipt = switched(receipt, wrapper, pending)
    elif current != rebaseline.without_device(receipt['files'][str(wrapper)]):
        raise RuntimeError('Interrupted switch: the wrapper is neither the old nor the new one')
    activate.save_receipt(receipt_path, receipt)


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


def swap_release(new, old, contents, event, receipt_path, receipt, options, wrapper, releases):
    """Stage and prove the new release, then point the wrapper at it with the one rename."""
    selection, kept = stage_and_prove(new, contents, receipt_path, receipt, options)
    swap_and_unstage(wrapper, new, old, kept, receipt_path, receipt, event, releases, options['owner_uid'])
    return selection


def upgrade_runtime(receipt_path, artifact_sha, deployment_sha, *, source=HERE, wrapper=activate.PACKAGE,
                    releases=RELEASES, package=activate.DIVERTED, vendor_unit=rebaseline.VENDOR_UNIT,
                    dropin_dirs=runtime.DROPIN_DIRS, trust_root=Path('/'), owner_uid=0,
                    package_version=rebaseline.installed_version, diversion_owned=activate.diversion_owned):
    require_root(owner_uid, trust_root, receipt_path)
    options = upgrade_options(package, vendor_unit, dropin_dirs, trust_root, owner_uid, package_version)
    with rebaseline.locked_directory(receipt_path.parent):
        receipt, moves, old = current_inputs(receipt_path, wrapper, releases, owner_uid,
                                             trust_root, diversion_owned)
        deployment = check_release(old, artifact_sha, deployment_sha)
        sources = read_sources(source, owner_uid, trust_root)
        new = releases / release_name(artifact_sha, deployment, sources)
        reserve(new, old)
        contents = release_contents((old / 'lldap').read_bytes(), deployment, sources)
        event = upgrade_event('upgrade', old, new, sources, moves, artifact_sha256=artifact_sha,
                              deployment_sha256=deployment_sha)
        selection = swap_release(new, old, contents, event, receipt_path, receipt, options, wrapper, releases)
        return {'from_release': str(old), 'to_release': str(new), 'selection': selection}


def upgrade_artifact(receipt_path, artifact, new_artifact_sha, artifact_sha, deployment_sha, *,
                     source=HERE, wrapper=activate.PACKAGE, releases=RELEASES, package=activate.DIVERTED,
                     vendor_unit=rebaseline.VENDOR_UNIT, dropin_dirs=runtime.DROPIN_DIRS,
                     trust_root=Path('/'), owner_uid=0, package_version=rebaseline.installed_version,
                     diversion_owned=activate.diversion_owned):
    """Stage a NEW reviewed binary beside the unchanged vendor package, unit and drop-ins."""
    require_root(owner_uid, trust_root, receipt_path)
    options = upgrade_options(package, vendor_unit, dropin_dirs, trust_root, owner_uid, package_version)
    with rebaseline.locked_directory(receipt_path.parent):
        receipt, moves, old = current_inputs(receipt_path, wrapper, releases, owner_uid,
                                             trust_root, diversion_owned)
        deployment = check_release(old, artifact_sha, deployment_sha)
        sources = read_sources(source, owner_uid, trust_root)
        data = read_artifact(artifact, new_artifact_sha, artifact_sha)
        contract = artifact_contract(deployment, new_artifact_sha)
        new = releases / release_name(new_artifact_sha, contract, sources)
        reserve(new, old)
        contents = release_contents(data, contract, sources)
        event = upgrade_event('upgrade-artifact', old, new, sources, moves, artifact_sha256=artifact_sha,
                              new_artifact_sha256=new_artifact_sha, deployment_sha256=deployment_sha)
        selection = swap_release(new, old, contents, event, receipt_path, receipt, options, wrapper, releases)
        return {'from_release': str(old), 'to_release': str(new), 'selection': selection}


def upgrade_options(package, vendor_unit, dropin_dirs, trust_root, owner_uid, package_version):
    return {'package': package, 'vendor_unit': vendor_unit, 'dropin_dirs': dropin_dirs,
            'trust_root': trust_root, 'owner_uid': owner_uid, 'package_version': package_version}


def current_inputs(receipt_path, wrapper, releases, owner_uid, trust_root, diversion_owned):
    """The receipt, its device moves and the release the wrapper points at, all proven owned."""
    settle_switch(receipt_path, wrapper)
    receipt = rebaseline.read_receipt(receipt_path, owner_uid, trust_root)
    moves = receipt.pop('_device_moves', {})
    if not diversion_owned():
        raise RuntimeError('Exact LOCAL diversion is required')
    return receipt, moves, current_release(receipt, wrapper, releases)


def release_contents(artifact, deployment, sources):
    contents = {'lldap': (artifact, 0o555), 'deployment.json': (deployment, 0o444)}
    contents |= {name: (sources[name], mode) for name, mode in RUNTIME_FILES.items()}
    return contents


def reserve(new, old):
    if new == old:
        raise RuntimeError('Runtime is already current')


def read_artifact(path, new_sha, old_sha):
    """Hash the reviewed binary once; the bytes hashed are the very bytes staged."""
    if not path.is_absolute():
        raise RuntimeError('Reviewed artifact path must be absolute')
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('Reviewed artifact must be a regular file')
    if new_sha == old_sha:
        raise RuntimeError('Reviewed artifact digest must differ from the current one')
    data = path.read_bytes()
    if activate.sha(data) != new_sha:
        raise RuntimeError('Reviewed artifact digest does not match')
    return data


def artifact_contract(deployment, new_sha):
    """The running contract with only the reviewed artifact digest replaced."""
    config = json.loads(deployment)
    config['artifact_sha256'] = new_sha
    return (json.dumps(config, sort_keys=True) + '\n').encode()


def upgrade_event(operation, old, new, sources, moves, **detail):
    return {'operation': operation, 'from_release': str(old), 'to_release': str(new),
            'runtime_sha256': activate.sha(sources['runtime.py']),
            'divert_runtime_sha256': activate.sha(sources['divert_runtime.py']),
            'utc': datetime.now(timezone.utc).isoformat(), 'device_renumbered': moves} | detail


def swap_and_unstage(wrapper, new, old, kept, receipt_path, receipt, event, releases, owner_uid):
    """One rename of the wrapper; remove the staging if the receipt cannot record the switch."""
    try:
        swap(wrapper, new, receipt_path, receipt, event)
    except BaseException:
        if wrapper_release(wrapper, releases) == old:
            settle_switch(receipt_path, wrapper)
            unstage(new, kept, receipt_path, json.loads(receipt_path.read_bytes()), owner_uid)
        raise


def stage_and_prove(new, contents, receipt_path, receipt, options):
    """Stage the release, then prove its own runtime selects the fork before anything points at it."""
    kept = stage(new, contents, receipt_path, receipt, options['owner_uid'])
    try:
        selection = staged_selection(new, options)
        if selection.get('selection') != 'reviewed_fork':
            raise RuntimeError(f'Staged runtime does not select the reviewed fork: {selection}')
    except BaseException:
        unstage(new, kept, receipt_path, receipt, options['owner_uid'])
        raise
    return selection, kept


def rollback_target(receipt, current):
    events = receipt.get('runtime_upgrades') or [{}]
    last = events[-1]
    if last.get('operation') not in SWAP_OPERATIONS or last.get('to_release') != str(current):
        raise RuntimeError('No recorded runtime upgrade to roll back')
    return Path(last['from_release'])


def rollback_runtime(receipt_path, *, wrapper=activate.PACKAGE, releases=RELEASES, trust_root=Path('/'),
                     owner_uid=0, diversion_owned=activate.diversion_owned):
    require_root(owner_uid, trust_root, receipt_path)
    with rebaseline.locked_directory(receipt_path.parent):
        receipt, moves, current = current_inputs(receipt_path, wrapper, releases, owner_uid,
                                                 trust_root, diversion_owned)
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
