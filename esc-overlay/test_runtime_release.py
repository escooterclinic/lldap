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
        # A reviewed binary outside every release: the input upgrade-artifact stages. It is
        # created here so no test writes it inside its own before/after comparison.
        self.reviewed = self.create(self.root / 'reviewed', b'fork two', 0o555)
        self.new_artifact_sha = runtime.digest(self.reviewed)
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

    def status_options(self):
        return {key: self.options()[key] for key in
                ('package', 'vendor_unit', 'dropin_dirs', 'trust_root', 'owner_uid', 'package_version')}

    def upgrade_artifact(self, artifact=None, new_sha=None, deployment_sha=None, **overrides):
        with patch.object(runtime_release.os, 'geteuid', return_value=0):
            return runtime_release.upgrade_artifact(
                self.receipt, artifact if artifact is not None else self.reviewed,
                new_sha or self.new_artifact_sha,
                self.artifact_sha, deployment_sha or self.deployment_sha, **(self.options() | overrides))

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

    def test_upgrade_artifact_stages_new_binary_and_keeps_vendor_inputs(self):
        old_deployment = (self.old / 'deployment.json').read_bytes()
        vendor = {path: path.read_bytes() for path in (self.package, self.unit, self.dropin)}
        report = self.upgrade_artifact()
        new_sha = self.new_artifact_sha
        new = Path(report['to_release'])
        self.assertEqual(report['from_release'], str(self.old))
        self.assertEqual((new.parent, new != self.old), (self.releases, True))
        self.assertEqual(report['selection']['selection'], 'reviewed_fork')
        self.assertEqual((new / 'lldap').read_bytes(), b'fork two')
        for name in ('runtime.py', 'divert_runtime.py'):
            self.assertEqual((new / name).read_bytes(), (HERE / name).read_bytes())
        want = json.loads(old_deployment) | {'artifact_sha256': new_sha}
        self.assertEqual((new / 'deployment.json').read_bytes(),
                         (json.dumps(want, sort_keys=True) + '\n').encode())
        self.assertEqual(new.name, runtime_release.release_name(
            new_sha, (new / 'deployment.json').read_bytes(),
            {name: (HERE / name).read_bytes() for name in runtime_release.RUNTIME_FILES}))
        self.assertEqual(self.wrapper.read_bytes(), runtime_release.wrapper_source(new))
        self.assertEqual({path: path.read_bytes() for path in vendor}, vendor)
        self.assertEqual((self.old / 'lldap').read_bytes(), b'fork')
        self.assertEqual((self.old / 'deployment.json').read_bytes(), old_deployment)

    def test_upgrade_artifact_records_both_hashes_and_leaves_the_old_release(self):
        new = Path(self.upgrade_artifact()['to_release'])
        receipt = self.receipt_data()
        self.assertEqual(receipt['release'], str(new))
        for name in runtime_release.RELEASE_FILES:
            self.assertEqual(receipt['files'][str(new / name)], activate.identity(new / name))
            self.assertIn(str(self.old / name), receipt['files'])
        event = receipt['runtime_upgrades'][-1]
        self.assertEqual((event['operation'], event['from_release'], event['to_release']),
                         ('upgrade-artifact', str(self.old), str(new)))
        self.assertEqual((event['artifact_sha256'], event['new_artifact_sha256']),
                         (self.artifact_sha, self.new_artifact_sha))
        self.assertEqual(event['deployment_sha256'], self.deployment_sha)
        rebaseline.read_receipt(self.receipt, os.getuid(), self.root)

    def test_upgrade_artifact_refuses_wrong_new_digest(self):
        self.assert_refused('artifact digest does not match',
                            lambda: self.upgrade_artifact(new_sha='0' * 64))

    def test_upgrade_artifact_refuses_symlink(self):
        link = self.root / 'reviewed-link'
        link.symlink_to(self.reviewed)
        self.assert_refused('regular file',
                            lambda: self.upgrade_artifact(link, self.new_artifact_sha))

    def test_upgrade_artifact_refuses_relative_path(self):
        # Relative to the test's own directory the file really is reachable, so only the
        # absolute-path refusal can stop it.
        relative = Path(os.path.relpath(self.reviewed))
        self.assert_refused('absolute', lambda: self.upgrade_artifact(relative, self.new_artifact_sha))

    def test_upgrade_artifact_refuses_digest_equal_to_the_running_one(self):
        same = self.create(self.root / 'reviewed-same', b'fork', 0o555)
        self.assert_refused('must differ', lambda: self.upgrade_artifact(same, self.artifact_sha))

    def test_upgrade_artifact_refuses_changed_old_artifact(self):
        self.create(self.old / 'lldap', b'tampered', 0o555)
        receipt = self.receipt_data()
        receipt['files'][str(self.old / 'lldap')] = activate.identity(self.old / 'lldap')
        activate.save_receipt(self.receipt, receipt)
        self.assert_refused('artifact digest mismatch', self.upgrade_artifact)

    def test_upgrade_artifact_refuses_changed_deployment_contract(self):
        self.assert_refused('deployment digest',
                            lambda: self.upgrade_artifact(deployment_sha='1' * 64))

    def test_upgrade_artifact_refuses_vendor_drift_and_leaves_nothing_behind(self):
        self.unit.write_bytes(b'new vendor unit')
        before, paths = self.snapshot(), self.tree()
        receipt = self.receipt.read_bytes()
        with self.assertRaisesRegex(RuntimeError, '(?i)vendor unit drift'):
            self.upgrade_artifact()
        self.assertEqual(self.snapshot() | {str(self.receipt): None},
                         before | {str(self.receipt): None})
        self.assertEqual(self.tree(), paths)
        self.assertEqual(json.loads(self.receipt.read_bytes()), json.loads(receipt))
        self.assertEqual(self.wrapper.read_bytes(), runtime_release.wrapper_source(self.old))

    def test_upgrade_artifact_receipt_failure_restores_wrapper(self):
        original = activate.identity(self.wrapper)
        real_save = activate.save_receipt

        def fail_on_swap(path, receipt):
            if receipt.get('release'):
                raise OSError('disk full')
            return real_save(path, receipt)

        with patch.object(runtime_release.activate, 'save_receipt', side_effect=fail_on_swap), \
             self.assertRaisesRegex(OSError, 'disk full'):
            self.upgrade_artifact()
        self.assertEqual(activate.identity(self.wrapper), original)
        self.assertNotIn('release', self.receipt_data())
        self.assertEqual(len(list(self.releases.iterdir())), 1)
        self.assertEqual(sorted(path.name for path in self.root.glob('.lldap-wrapper-*')), [])

    def test_rollback_after_upgrade_artifact_selects_the_old_binary(self):
        new = Path(self.upgrade_artifact()['to_release'])
        report = self.rollback()
        self.assertEqual((report['from_release'], report['to_release']), (str(new), str(self.old)))
        self.assertEqual(self.wrapper.read_bytes(), runtime_release.wrapper_source(self.old))
        self.assertEqual((new / 'lldap').read_bytes(), b'fork two')
        self.assertEqual((self.old / 'lldap').read_bytes(), b'fork')
        receipt = self.receipt_data()
        self.assertEqual(receipt['release'], str(self.old))
        self.assertEqual(receipt['runtime_upgrades'][-1]['operation'], 'rollback')
        selected, selection = runtime.select_binary(self.old, self.package, VERSION,
                                                    owner_uid=os.getuid(), vendor_unit=self.unit,
                                                    trust_root=self.root, dropin_dirs=(self.dropins,))
        self.assertEqual((selected, selection['artifact_sha256']),
                         (self.old / 'lldap', self.artifact_sha))
        rebaseline.read_receipt(self.receipt, os.getuid(), self.root)

    def test_status_after_upgrade_artifact_reports_instances_still_on_the_old_binary(self):
        new = Path(self.upgrade_artifact()['to_release'])
        proc = self.root / 'proc'
        for pid, target in [(111, self.old / 'lldap'), (222, new / 'lldap')]:
            (proc / str(pid)).mkdir(parents=True)
            (proc / str(pid) / 'exe').symlink_to(target)

        def control(*arguments):
            if arguments[0] == 'list-units':
                return 'lldap.service loaded active running LLDAP\nlldap@1.service loaded active running LLDAP 1\n'
            return {'lldap.service': '111', 'lldap@1.service': '222'}[arguments[4]]

        before = self.snapshot()
        report, code = rebaseline.status(new, systemctl=control, proc_root=proc, **self.status_options())
        self.assertEqual(code, 3)
        self.assertEqual(report['release'], str(new))
        self.assertEqual(report['selection']['selection'], 'reviewed_fork')
        self.assertEqual(report['instances']['lldap.service'],
                         {'pid': 111, 'executable': str(self.old / 'lldap'), 'running': 'unknown'})
        self.assertEqual(report['instances']['lldap@1.service']['running'], 'reviewed_fork')
        self.assertEqual(self.snapshot(), before)

    def test_rebaseline_after_upgrade_artifact_targets_current_release(self):
        new = Path(self.upgrade_artifact()['to_release'])
        receipt = rebaseline.read_receipt(self.receipt, os.getuid(), self.root)
        self.assertEqual(rebaseline.deployment_path(receipt), new / 'deployment.json')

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

    def power_loss(self, action, stop_after):
        """Run action in a child that dies, without any clean-up, right after os.replace(onto stop_after)."""
        real = os.replace
        child = os.fork()
        if child == 0:
            def replace_and_die(source, destination):
                real(source, destination)
                if Path(destination) == stop_after:
                    os._exit(9)
            with patch.object(runtime_release.os, 'replace', replace_and_die):
                try:
                    action()
                finally:
                    os._exit(1)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), 9)

    def test_the_same_binary_can_go_live_again_after_a_rollback(self):
        first = Path(self.upgrade_artifact()['to_release'])
        (first / '__pycache__').mkdir()  # a release that has run leaves one behind
        self.rollback()
        self.assertEqual(Path(self.upgrade_artifact()['to_release']), first)
        self.assertEqual(runtime_release.wrapper_release(self.wrapper, self.releases), first)
        self.rollback()
        self.assertEqual(runtime_release.wrapper_release(self.wrapper, self.releases), self.old)

    def test_a_failed_second_try_keeps_the_release_that_was_there(self):
        first = Path(self.upgrade_artifact()['to_release'])
        self.rollback()
        before = {name: activate.identity(first / name) for name in runtime_release.RELEASE_FILES}
        with patch.object(runtime_release, 'staged_selection', return_value={'selection': 'vendor_package'}), \
             self.assertRaisesRegex(RuntimeError, 'does not select the reviewed fork'):
            self.upgrade_artifact()
        self.assertEqual({path.name: activate.identity(path) for path in first.glob('*')}, before)
        self.upgrade_artifact()

    def test_staging_resumes_after_a_power_loss(self):
        real, made = activate.create_owned, []

        def create_and_die(path, data, mode):
            record = real(path, data, mode)
            made.append(path)
            if len(made) == 2:
                os._exit(9)
            return record

        child = os.fork()
        if child == 0:
            with patch.object(runtime_release.activate, 'create_owned', create_and_die):
                try:
                    self.upgrade_artifact()
                finally:
                    os._exit(1)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), 9)
        self.assertEqual(runtime_release.wrapper_release(self.wrapper, self.releases), self.old)
        new = Path(self.upgrade_artifact()['to_release'])
        self.assertEqual((new / 'lldap').read_bytes(), b'fork two')
        self.assertTrue(all(str(new / name) in self.receipt_data()['files']
                            for name in runtime_release.RELEASE_FILES))

    def test_rollback_works_after_a_power_loss_in_the_cleanup(self):
        live = Path(self.upgrade_artifact()['to_release'])
        (self.source / 'runtime.py').write_bytes((HERE / 'runtime.py').read_bytes() + b'# next\n')
        real = activate.remove_owned

        def remove_and_die(path, record, owner_uid):
            real(path, record, owner_uid)
            raise KeyboardInterrupt('power loss')

        with patch.object(runtime_release, 'staged_selection', return_value={'selection': 'vendor_package'}), \
             patch.object(runtime_release.activate, 'remove_owned', remove_and_die), \
             self.assertRaisesRegex(KeyboardInterrupt, 'power loss'):
            self.upgrade(self.new_artifact_sha, runtime.digest(live / 'deployment.json'))
        self.assertEqual([name for name in self.receipt_data()['files'] if not Path(name).exists()], [])
        self.assertEqual(self.rollback()['to_release'], str(self.old))

    def test_a_full_disk_while_staging_does_not_lock_the_next_run(self):
        real, made = activate.create_owned, []

        def disk_full(path, data, mode):
            made.append(path)
            if len(made) == 2:
                path.write_bytes(data[:3])
                raise OSError('disk full')
            return real(path, data, mode)

        with patch.object(runtime_release.activate, 'create_owned', disk_full), \
             self.assertRaisesRegex(RuntimeError, 'Unrecorded staged file left in place'):
            self.upgrade_artifact()
        self.assertEqual([name for name in self.receipt_data()['files'] if not Path(name).exists()], [])
        with self.assertRaisesRegex(RuntimeError, 'already exists and differs'):
            self.upgrade_artifact()
        made[1].unlink()  # the one file the message names
        self.upgrade_artifact()

    def test_the_service_user_can_enter_the_release_whatever_the_umask(self):
        before = os.umask(0o077)
        try:
            new = Path(self.upgrade_artifact()['to_release'])
            self.assertEqual(new.stat().st_mode & 0o777, 0o755)
            self.rollback()
            new.chmod(0o700)  # as an earlier run could have left it
            self.upgrade_artifact()
        finally:
            os.umask(before)
        self.assertEqual(new.stat().st_mode & 0o777, 0o755)

    def test_a_different_file_in_the_staged_release_is_refused_and_left_alone(self):
        new = Path(self.upgrade_artifact()['to_release'])
        self.rollback()
        foreign = self.create(new / 'extra', b'not ours')
        with self.assertRaisesRegex(RuntimeError, 'already exists and differs'):
            self.upgrade_artifact()
        self.assertEqual(foreign.read_bytes(), b'not ours')
        self.assertEqual(runtime_release.wrapper_release(self.wrapper, self.releases), self.old)

    def test_a_torn_staged_file_is_refused(self):
        reserved = []

        def stop(new, old):
            reserved.append(new)
            raise RuntimeError('stop')

        with patch.object(runtime_release, 'reserve', stop), self.assertRaisesRegex(RuntimeError, 'stop'):
            self.upgrade_artifact()
        self.create(self.directory(reserved[0]) / 'lldap', b'fork', 0o555)  # the first bytes only
        with self.assertRaisesRegex(RuntimeError, 'already exists and differs'):
            self.upgrade_artifact()

    def test_rollback_works_after_a_power_loss_right_after_the_switch(self):
        self.power_loss(self.upgrade_artifact, self.wrapper)
        new = runtime_release.wrapper_release(self.wrapper, self.releases)
        self.assertNotEqual(new, self.old)
        try:
            report = self.rollback()
        except RuntimeError as refusal:
            self.fail(f'the way back is blocked: {refusal}')
        self.assertEqual(report, {'from_release': str(new), 'to_release': str(self.old)})
        self.assertNotIn('pending_switch', self.receipt_data())
        self.assertEqual([event['operation'] for event in self.receipt_data()['runtime_upgrades']],
                         ['upgrade-artifact', 'rollback'])

    def test_a_power_loss_before_the_switch_is_forgotten(self):
        self.power_loss(self.upgrade_artifact_until_pending, self.receipt)
        self.assertIn('pending_switch', self.receipt_data())
        self.assertEqual(runtime_release.wrapper_release(self.wrapper, self.releases), self.old)
        self.upgrade_artifact()
        self.assertEqual([event['operation'] for event in self.receipt_data()['runtime_upgrades']],
                         ['upgrade-artifact'])

    def upgrade_artifact_until_pending(self):
        """Dies at the save of the pending switch: every earlier save goes round the patched rename."""
        real_save = activate.save_receipt

        def save(path, receipt):
            if 'pending_switch' in receipt:
                return real_save(path, receipt)
            path.write_text(json.dumps(receipt, sort_keys=True) + '\n')

        with patch.object(runtime_release.activate, 'save_receipt', save):
            self.upgrade_artifact()

    def test_an_interrupted_switch_to_a_foreign_wrapper_is_refused(self):
        self.power_loss(self.upgrade_artifact, self.wrapper)
        self.create(self.wrapper, b'foreign', 0o555)
        with self.assertRaisesRegex(RuntimeError, 'neither the old nor the new'):
            self.rollback()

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
