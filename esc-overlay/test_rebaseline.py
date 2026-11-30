import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import activate
import rebaseline
import runtime


class RebaselineTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.release = self.root / 'release'
        self.release.mkdir()
        self.release.chmod(0o755)
        self.dropins = self.root / 'dropins'
        self.dropins.mkdir()
        self.dropins.chmod(0o755)
        self.package = self.create(self.root / 'lldap.distrib', b'vendor', 0o555)
        self.artifact = self.create(self.release / 'lldap', b'fork', 0o555)
        self.wrapper = self.create(self.root / 'lldap', b'wrapper', 0o555)
        self.runtime = self.create(self.release / 'runtime.py', b'runtime', 0o444)
        self.divert_runtime = self.create(self.release / 'divert_runtime.py', b'divert runtime', 0o444)
        self.unit = self.create(self.root / 'lldap.service', b'vendor unit')
        self.dropin = self.create(self.dropins / 'override.conf', b'vendor drop-in')
        self.old_version = '0.6.3-1+1.3'
        self.new_version = '0.6.3-1+1.4'
        self.config = {
            'format': 'lldap-esc-overlay-v1',
            'baseline_package_version': self.old_version,
            'baseline_sha256': runtime.digest(self.package),
            'artifact_sha256': runtime.digest(self.artifact),
            'baseline_unit_sha256': runtime.digest(self.unit),
            'baseline_dropins': {str(self.dropin): runtime.digest(self.dropin)},
        }
        self.old_config = (json.dumps(self.config, sort_keys=True) + '\n').encode()
        self.deployment = self.create(self.release / 'deployment.json', self.old_config, 0o444)
        self.deployment_sha = runtime.digest(self.deployment)
        self.previous = self.release / f'deployment.json.{self.deployment_sha}.prev'
        self.receipt = self.root / 'receipt.json'
        self.owned = (self.deployment, self.artifact, self.wrapper, self.runtime, self.divert_runtime)
        activate.save_receipt(self.receipt, {
            'format': 'lldap-diversion-owner-v1',
            'diversion_added': True,
            'mask_owned': False,
            'state': 'active_pending_authenticated_controls',
            'files': {str(path): activate.identity(path) for path in self.owned},
        })

    def create(self, path, data, mode=0o644):
        path.unlink(missing_ok=True)
        path.write_bytes(data)
        path.chmod(mode)
        return path

    def options(self):
        return {
            'package': self.package,
            'vendor_unit': self.unit,
            'trust_root': self.root,
            'owner_uid': os.getuid(),
            'dropin_dirs': (self.dropins,),
            'package_version': lambda: self.new_version,
        }

    def run_rebaseline(self, version=None, package_sha=None, deployment_sha=None, **overrides):
        options = self.options() | {'diversion_owned': lambda: True} | overrides
        with patch.object(rebaseline.os, 'geteuid', return_value=0):
            return rebaseline.rebaseline(
                self.receipt, version or self.new_version,
                package_sha or self.config['baseline_sha256'],
                deployment_sha or self.deployment_sha, **options)

    def test_ownership_override_does_not_grant_root_authority(self):
        before = self.snapshot()
        with (patch.object(rebaseline.os, 'geteuid', return_value=12345),
              self.assertRaisesRegex(RuntimeError, 'root deployment owner')):
            rebaseline.rebaseline(self.receipt, self.new_version, self.config['baseline_sha256'],
                                 self.deployment_sha, owner_uid=12345)
        self.assertEqual(self.snapshot(), before)

    def snapshot(self):
        return {path: activate.identity(path) for path in self.root.rglob('*') if path.is_file()}

    def assert_refusal(self, message, **options):
        before = self.snapshot()
        with self.assertRaisesRegex((RuntimeError, OSError), message):
            self.run_rebaseline(**options)
        self.assertEqual(self.snapshot(), before)

    def test_version_only_change_updates_contract_and_receipt(self):
        status = self.run_rebaseline()
        self.assertEqual(status['selection'], 'reviewed_fork')
        want = self.config | {'baseline_package_version': self.new_version}
        self.assertEqual(self.deployment.read_text(), json.dumps(want, sort_keys=True) + '\n')
        self.assertEqual(self.previous.read_bytes(), self.old_config)
        receipt = json.loads(self.receipt.read_text())
        for path in self.owned + (self.previous,):
            self.assertEqual(receipt['files'][str(path)], activate.identity(path))
        for path in (self.deployment, self.previous):
            self.assertEqual(activate.identity(path)['mode'], 0o444)
        self.assertEqual(receipt['state'], 'active_pending_authenticated_controls')
        [event] = receipt['rebaselines']
        self.assertTrue(event.pop('utc'))
        self.assertEqual(event, {
            'from_version': self.old_version,
            'to_version': self.new_version,
            'previous_deployment_sha256': self.deployment_sha,
            'new_deployment_sha256': runtime.digest(self.deployment),
            'package_sha256': self.config['baseline_sha256'],
            'device_renumbered': {},
        })

    def test_changed_package_bytes_require_reviewed_rebuild(self):
        self.create(self.package, b'new vendor bytes', 0o555)
        self.assert_refusal(r'(?i)reviewed.*rebuild', package_sha=runtime.digest(self.package))
        self.assert_refusal(r'(?i)reviewed.*rebuild')

    def test_receipt_write_failure_restores_original_contract_identity(self):
        with patch.object(rebaseline.activate, 'save_receipt', side_effect=OSError('receipt write failed')):
            self.assert_refusal('receipt write failed')

    def test_unchanged_version_is_refused(self):
        self.assert_refusal(r'(?i)version', version=self.old_version,
                            package_version=lambda: self.old_version)

    def test_dpkg_version_mismatch_is_refused(self):
        self.assert_refusal(r'(?i)version', package_version=lambda: 'other')

    def test_deployment_digest_mismatch_is_refused(self):
        self.assert_refusal(r'(?i)deployment', deployment_sha='0' * 64)

    def test_owned_file_inode_drift_is_refused(self):
        replacement = self.create(self.release / 'replacement', self.runtime.read_bytes(), 0o444)
        replacement.replace(self.runtime)
        self.assert_refusal(r'(?i)identity|ownership|owned file')

    def renumber_device(self, path, device):
        receipt = json.loads(self.receipt.read_text())
        receipt['files'][str(path)]['device'] = device
        self.receipt.write_text(json.dumps(receipt))
        self.receipt.chmod(0o600)

    def test_container_device_renumber_is_repinned(self):
        receipt = json.loads(self.receipt.read_text())
        live = next(iter(receipt['files'].values()))['device']
        for record in receipt['files'].values():
            record['device'] = live + 2
        self.receipt.write_text(json.dumps(receipt))
        self.receipt.chmod(0o600)
        self.run_rebaseline()
        saved = json.loads(self.receipt.read_text())
        self.assertTrue(all(record['device'] == live for record in saved['files'].values()))
        self.assertEqual(saved['rebaselines'][-1]['device_renumbered'], {str(live + 2): live})
        self.assertNotIn('_device_moves', saved)

    def test_one_file_on_another_device_is_refused(self):
        receipt = json.loads(self.receipt.read_text())
        first = next(iter(receipt['files']))
        live = receipt['files'][first]['device']
        self.renumber_device(Path(first), live + 7)
        self.assert_refusal(r'(?i)distinct filesystems|split across')

    def test_dropin_drift_is_refused(self):
        self.dropin.write_bytes(b'new drop-in')
        self.assert_refusal(r'(?i)drop-in')

    def test_vendor_unit_drift_is_refused(self):
        self.unit.write_bytes(b'new unit')
        self.assert_refusal(r'(?i)vendor unit')

    def test_artifact_contract_drift_is_refused_even_with_matching_receipt_identity(self):
        self.create(self.artifact, b'other artifact', 0o555)
        receipt = json.loads(self.receipt.read_text())
        receipt['files'][str(self.artifact)] = activate.identity(self.artifact)
        activate.save_receipt(self.receipt, receipt)
        self.assert_refusal(r'(?i)artifact')

    def test_group_writable_receipt_is_refused(self):
        self.receipt.chmod(0o660)
        self.assert_refusal(r'(?i)receipt')

    def test_missing_diversion_is_refused(self):
        self.assert_refusal(r'(?i)diversion', diversion_owned=lambda: False)

    def test_previous_deployment_destination_is_never_overwritten(self):
        self.create(self.previous, b'other bytes', 0o444)
        self.assert_refusal(r'(?i)prev|already exists')

    def test_subsequent_revision_appends_history_and_keeps_earlier_contract(self):
        self.run_rebaseline()
        prior_bytes = self.deployment.read_bytes()
        prior_sha = runtime.digest(self.deployment)
        next_version = '0.6.3-1+1.5'
        self.run_rebaseline(version=next_version, deployment_sha=prior_sha,
                            package_version=lambda: next_version)
        receipt = json.loads(self.receipt.read_text())
        self.assertEqual([event['to_version'] for event in receipt['rebaselines']],
                         [self.new_version, next_version])
        self.assertEqual(self.previous.read_bytes(), self.old_config)
        next_previous = self.release / f'deployment.json.{prior_sha}.prev'
        self.assertEqual(next_previous.read_bytes(), prior_bytes)
        self.assertEqual(receipt['files'][str(next_previous)], activate.identity(next_previous))

    def test_rollback_after_rebaseline_retains_release_files(self):
        self.run_rebaseline()
        unowned = self.create(self.release / 'unowned', b'foreign release file')
        receipt = json.loads(self.receipt.read_text())
        active = True

        def control(operation, *arguments):
            nonlocal active
            if operation == 'stop':
                active = False
            if operation == 'start':
                active = True
            return 'active' if active else 'inactive'

        def remove_diversion(operation):
            self.assertEqual(operation, 'remove')
            self.package.rename(self.wrapper)

        with patch.multiple(activate, PACKAGE=self.wrapper, DIVERTED=self.package), \
             patch.object(activate, 'diversion_owned', return_value=True), \
             patch.object(activate, 'systemctl', side_effect=control), \
             patch.object(activate, 'change_diversion', side_effect=remove_diversion), \
             patch.object(activate.contract, 'trusted_ancestors',
                          wraps=activate.contract.trusted_ancestors) as trusted:
            if os.getuid() == 0:
                # The production default root is '/', while the test owns only its temporary tree.
                trusted.side_effect = lambda path, uid, root: runtime.trusted_ancestors(
                    path, uid, self.root)
            activate.rollback_preflight(receipt, os.getuid())
            activate.restore(receipt, self.receipt, owner_uid=os.getuid(), trust_root=self.root)
        retained = {path.name for path in self.release.iterdir()}
        self.assertTrue({'lldap', 'deployment.json', 'unowned'} <= retained)
        self.assertTrue(any(name.endswith('.prev') for name in retained))
        self.assertEqual(unowned.read_bytes(), b'foreign release file')
        self.assertEqual(self.wrapper.read_bytes(), b'vendor')
        self.assertTrue(active)
        self.assertEqual(json.loads(self.receipt.read_text())['state'], 'baseline_restored')

    def test_status_reports_mixed_running_executables_read_only(self):
        self.run_rebaseline()
        proc = self.root / 'proc'
        for pid, target in [(123, self.artifact), (456, self.package)]:
            entry = proc / str(pid)
            entry.mkdir(parents=True)
            (entry / 'exe').symlink_to(target)

        def control(*arguments):
            if arguments[0] == 'list-units':
                self.assertEqual(arguments[1:], ('--type=service', '--all', '--plain',
                                                '--no-legend', '--no-pager', 'lldap.service',
                                                'lldap@*.service'))
                return ('lldap.service loaded active running LLDAP\n'
                        'lldap@replica.service loaded active running LLDAP replica\n'
                        'lldap@standby.service loaded inactive dead LLDAP standby\n')
            self.assertEqual(arguments[:4], ('show', '-p', 'MainPID', '--value'))
            return {'lldap.service': '123', 'lldap@replica.service': '456',
                    'lldap@standby.service': '0'}[arguments[4]]

        before = {path: activate.identity(path) for path in self.owned + (self.receipt,)}
        report, code = rebaseline.status(self.release, proc_root=proc, systemctl=control,
                                        **self.options())
        self.assertEqual(code, 3)
        self.assertEqual(report['package_version'], self.new_version)
        self.assertEqual(report['baseline_package_version'], self.new_version)
        self.assertEqual(report['selection']['selection'], 'reviewed_fork')
        self.assertEqual(report['instances'], {
            'lldap.service': {'pid': 123, 'executable': str(self.artifact),
                              'running': 'reviewed_fork'},
            'lldap@replica.service': {'pid': 456, 'executable': str(self.package),
                                      'running': 'vendor'},
        })
        self.assertEqual({path: activate.identity(path) for path in before}, before)
        executable = proc / '456' / 'exe'
        executable.unlink()
        executable.symlink_to(self.artifact)
        _, code = rebaseline.status(self.release, proc_root=proc, systemctl=control,
                                    **self.options())
        self.assertEqual(code, 0)

    def test_status_reports_pending_selection_before_rebaseline(self):
        report, code = rebaseline.status(self.release, systemctl=lambda *arguments: '',
                                        **self.options())
        self.assertEqual(code, 3)
        self.assertEqual(report['baseline_package_version'], self.old_version)
        self.assertEqual(report['selection']['selection'], 'reviewed_fork')
        self.assertEqual(report['selection']['package_version_change'],
                         {'from': self.old_version, 'to': self.new_version})
        self.assertEqual(report['instances'], {})
