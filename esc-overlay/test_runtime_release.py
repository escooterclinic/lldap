import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import activate
import rebaseline
import runtime
import runtime_release

HERE = Path(__file__).resolve().parent
VERSION = '0.6.3-1+1.4'


class RuntimeReleaseTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.releases = self.directory(self.root / 'releases')
        self.dropins = self.directory(self.root / 'dropins')
        self.source = self.directory(self.root / 'source')
        self.package = self.create(self.root / 'lldap.distrib', b'vendor', 0o555)
        self.unit = self.create(self.root / 'lldap.service', b'vendor unit')
        self.dropin = self.create(self.dropins / 'override.conf', b'vendor drop-in')
        for name in ('runtime.py', 'divert_runtime.py'):
            self.create(self.source / name, (HERE / name).read_bytes())
        self.artifact_sha = runtime.digest(self.create(self.root / 'artifact', b'fork', 0o555))
        self.old = self.directory(self.releases / self.artifact_sha)
        self.config = {
            'format': 'lldap-esc-overlay-v1', 'baseline_package_version': VERSION,
            'baseline_sha256': runtime.digest(self.package), 'artifact_sha256': self.artifact_sha,
            'baseline_unit_sha256': runtime.digest(self.unit),
            'baseline_dropins': {str(self.dropin): runtime.digest(self.dropin)},
        }
        deployment = (json.dumps(self.config, sort_keys=True) + '\n').encode()
        self.deployment_sha = activate.sha(deployment)
        owned = [self.create(self.old / 'lldap', b'fork', 0o555),
                 self.create(self.old / 'runtime.py', b'old runtime', 0o555),
                 self.create(self.old / 'divert_runtime.py', b'old divert runtime', 0o555),
                 self.create(self.old / 'deployment.json', deployment, 0o444)]
        self.wrapper = self.create(self.root / 'lldap', runtime_release.wrapper_source(self.old), 0o555)
        owned.append(self.wrapper)
        self.receipt = self.root / 'receipt.json'
        activate.save_receipt(self.receipt, {
            'format': 'lldap-diversion-owner-v1', 'diversion_added': True, 'mask_owned': False,
            'state': 'active_pending_authenticated_controls',
            'files': {str(path): activate.identity(path) for path in owned},
        })

    def directory(self, path):
        path.mkdir()
        path.chmod(0o755)
        return path

    def create(self, path, data, mode=0o644):
        path.unlink(missing_ok=True)
        path.write_bytes(data)
        path.chmod(mode)
        return path

    def options(self):
        return {'source': self.source, 'wrapper': self.wrapper, 'releases': self.releases,
                'package': self.package, 'vendor_unit': self.unit, 'trust_root': self.root,
                'owner_uid': os.getuid(), 'dropin_dirs': (self.dropins,),
                'package_version': lambda: VERSION, 'diversion_owned': lambda: True}

    def rollback_options(self):
        return {key: self.options()[key] for key in
                ('wrapper', 'releases', 'trust_root', 'owner_uid', 'diversion_owned')}

    def upgrade(self, artifact_sha=None, deployment_sha=None, **overrides):
        with patch.object(runtime_release.os, 'geteuid', return_value=0):
            return runtime_release.upgrade_runtime(
                self.receipt, artifact_sha or self.artifact_sha,
                deployment_sha or self.deployment_sha, **(self.options() | overrides))

    def rollback(self):
        with patch.object(runtime_release.os, 'geteuid', return_value=0):
            return runtime_release.rollback_runtime(self.receipt, **self.rollback_options())

    def snapshot(self):
        return {str(path): activate.identity(path) for path in self.root.rglob('*') if path.is_file()}

    def tree(self):
        return sorted(str(path) for path in self.root.rglob('*'))

    def assert_refused(self, message, call):
        before, paths = self.snapshot(), self.tree()
        with self.assertRaisesRegex((RuntimeError, OSError), message):
            call()
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.tree(), paths)

    def receipt_data(self):
        return json.loads(self.receipt.read_bytes())

    def test_upgrade_stages_same_artifact_and_swaps_wrapper(self):
        old_files = {name: (self.old / name).read_bytes() for name in runtime_release.RELEASE_FILES}
        report = self.upgrade()
        new = Path(report['to_release'])
        self.assertEqual(report['from_release'], str(self.old))
        self.assertEqual(new.parent, self.releases)
        self.assertNotEqual(new, self.old)
        self.assertEqual(report['selection']['selection'], 'reviewed_fork')
        self.assertEqual((new / 'lldap').read_bytes(), b'fork')
        for name in ('runtime.py', 'divert_runtime.py'):
            self.assertEqual((new / name).read_bytes(), (HERE / name).read_bytes())
        self.assertEqual((new / 'deployment.json').read_bytes(), old_files['deployment.json'])
        self.assertEqual(self.wrapper.read_bytes(), runtime_release.wrapper_source(new))
        self.assertFalse((new / '__pycache__').exists())
        self.assertEqual({name: (self.old / name).read_bytes() for name in old_files}, old_files)
        receipt = self.receipt_data()
        self.assertEqual(receipt['release'], str(new))
        for name in runtime_release.RELEASE_FILES:
            self.assertEqual(receipt['files'][str(new / name)], activate.identity(new / name))
            self.assertIn(str(self.old / name), receipt['files'])
        self.assertEqual(receipt['files'][str(self.wrapper)], activate.identity(self.wrapper))
        event = receipt['runtime_upgrades'][-1]
        self.assertEqual((event['operation'], event['from_release'], event['to_release']),
                         ('upgrade', str(self.old), str(new)))
        self.assertEqual(event['artifact_sha256'], self.artifact_sha)
        rebaseline.read_receipt(self.receipt, os.getuid(), self.root)

    def test_refuses_on_artifact_mismatch(self):
        self.assert_refused('artifact digest mismatch', lambda: self.upgrade(artifact_sha='0' * 64))

    def test_refuses_on_changed_release_artifact(self):
        receipt = self.receipt_data()
        self.create(self.old / 'lldap', b'tampered', 0o555)
        receipt['files'][str(self.old / 'lldap')] = activate.identity(self.old / 'lldap')
        activate.save_receipt(self.receipt, receipt)
        self.assert_refused('artifact digest mismatch', self.upgrade)

    def test_refuses_without_receipt(self):
        self.receipt.unlink()
        self.assert_refused('', self.upgrade)

    def test_refuses_on_deployment_digest_mismatch(self):
        self.assert_refused('deployment digest', lambda: self.upgrade(deployment_sha='1' * 64))

    def test_refuses_without_root(self):
        before = self.snapshot()
        with self.assertRaisesRegex(RuntimeError, 'root deployment owner'):
            runtime_release.upgrade_runtime(self.receipt, self.artifact_sha, self.deployment_sha,
                                            **(self.options() | {'owner_uid': 12345}))
        self.assertEqual(self.snapshot(), before)

    def test_refuses_foreign_wrapper(self):
        receipt = self.receipt_data()
        self.create(self.wrapper, runtime_release.wrapper_source(self.old) + b'# edited\n', 0o555)
        receipt['files'][str(self.wrapper)] = activate.identity(self.wrapper)
        activate.save_receipt(self.receipt, receipt)
        self.assert_refused('not an owned release wrapper', self.upgrade)

    def test_refuses_when_runtime_already_current(self):
        self.upgrade()
        before = self.snapshot()
        new = Path(self.receipt_data()['release'])
        with self.assertRaisesRegex(RuntimeError, 'already current|already exists'):
            self.upgrade(deployment_sha=runtime.digest(new / 'deployment.json'))
        self.assertEqual(self.snapshot(), before)

    def test_swap_is_atomic(self):
        replaced = []
        real_replace = os.replace

        def record(source, destination):
            replaced.append((Path(source), Path(destination)))
            return real_replace(source, destination)

        with patch.object(runtime_release.os, 'replace', side_effect=record):
            report = self.upgrade()
        onto_wrapper = [source for source, destination in replaced if destination == self.wrapper]
        self.assertEqual(len(onto_wrapper), 1)
        self.assertEqual(onto_wrapper[0].parent, self.wrapper.parent)
        self.assertFalse(onto_wrapper[0].exists())
        self.assertEqual(self.wrapper.read_bytes(),
                         runtime_release.wrapper_source(Path(report['to_release'])))
        self.assertEqual(sorted(path.name for path in self.root.glob('.lldap-wrapper-*')), [])

    def test_receipt_failure_after_swap_restores_wrapper(self):
        original = activate.identity(self.wrapper)
        real_save = activate.save_receipt
        calls = []

        def fail_on_swap(path, receipt):
            calls.append(receipt.get('release'))
            if receipt.get('release'):
                raise OSError('disk full')
            return real_save(path, receipt)

        with patch.object(runtime_release.activate, 'save_receipt', side_effect=fail_on_swap), \
             self.assertRaisesRegex(OSError, 'disk full'):
            self.upgrade()
        self.assertEqual(activate.identity(self.wrapper), original)
        self.assertNotIn('release', self.receipt_data())
        self.assertEqual(len(list(self.releases.iterdir())), 1)
        self.assertEqual(sorted(path.name for path in self.root.glob('.lldap-wrapper-*')), [])

    def test_staging_failure_leaves_no_trace(self):
        before, paths = self.snapshot(), self.tree()
        receipt = self.receipt.read_bytes()
        vendor = (self.package, {'selection': 'vendor_package', 'reason': 'forced'})
        with patch.object(runtime_release, 'staged_selection', return_value=vendor[1]), \
             self.assertRaisesRegex(RuntimeError, 'does not select the reviewed fork'):
            self.upgrade()
        self.assertEqual(self.snapshot() | {str(self.receipt): None},
                         before | {str(self.receipt): None})
        self.assertEqual(self.tree(), paths)
        self.assertEqual(json.loads(self.receipt.read_bytes()), json.loads(receipt))

    def test_staged_runtime_proof_uses_staged_bytes(self):
        self.create(self.source / 'runtime.py', b'raise SystemExit("broken runtime")\n')
        before = self.tree()
        with self.assertRaises(BaseException):
            self.upgrade()
        self.assertEqual(self.tree(), before)
        self.assertEqual(self.wrapper.read_bytes(), runtime_release.wrapper_source(self.old))

    def test_rollback_restores_previous_release(self):
        new = Path(self.upgrade()['to_release'])
        report = self.rollback()
        self.assertEqual((report['from_release'], report['to_release']), (str(new), str(self.old)))
        self.assertEqual(self.wrapper.read_bytes(), runtime_release.wrapper_source(self.old))
        receipt = self.receipt_data()
        self.assertEqual(receipt['release'], str(self.old))
        self.assertEqual(receipt['runtime_upgrades'][-1]['operation'], 'rollback')
        for name in runtime_release.RELEASE_FILES:
            self.assertTrue((new / name).exists())
            self.assertTrue((self.old / name).exists())
        rebaseline.read_receipt(self.receipt, os.getuid(), self.root)

    def test_rollback_refuses_without_recorded_upgrade(self):
        self.assert_refused('No recorded runtime upgrade', self.rollback)

    def test_rollback_refuses_twice(self):
        self.upgrade()
        self.rollback()
        self.assert_refused('No recorded runtime upgrade', self.rollback)

    def test_rebaseline_after_upgrade_targets_current_release(self):
        new = Path(self.upgrade()['to_release'])
        receipt = rebaseline.read_receipt(self.receipt, os.getuid(), self.root)
        self.assertEqual(rebaseline.deployment_path(receipt), new / 'deployment.json')

    def test_wrapper_source_matches_prepare(self):
        import prepare
        output = self.root / 'bundle'
        dropins = {str(self.dropin): runtime.digest(self.dropin)}
        prepare.prepare(output, self.root / 'artifact', self.artifact_sha, VERSION,
                        runtime.digest(self.package), runtime.digest(self.unit), dropins,
                        package_diversion=True)
        release = Path('/opt/lldap-esc/releases') / self.artifact_sha
        self.assertEqual((output / 'usr/bin/lldap').read_bytes(), runtime_release.wrapper_source(release))
        self.assertEqual(runtime_release.wrapper_release(output / 'usr/bin/lldap',
                                                         Path('/opt/lldap-esc/releases')), release)


if __name__ == '__main__':
    unittest.main()
