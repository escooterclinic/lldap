#!/usr/bin/env python3
"""Run behavioral guard-removal controls in isolated source copies."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
CASES = (
    ('runtime-upgrade-artifact', 'runtime_release.py',
     "    if config.get('artifact_sha256') != artifact_sha or runtime.digest(old / 'lldap') != artifact_sha:",
     '    if False:',
     'test_runtime_release.RuntimeReleaseTests.test_refuses_on_artifact_mismatch'),
    ('runtime-upgrade-wrapper-ownership', 'runtime_release.py',
     '    if release is None or data != wrapper_source(release):', '    if release is None:',
     'test_runtime_release.RuntimeReleaseTests.test_refuses_foreign_wrapper'),
    ('runtime-upgrade-atomic-swap', 'runtime_release.py',
     '        os.replace(staged, wrapper)',
     '        wrapper.chmod(0o755)\n        wrapper.write_bytes(staged.read_bytes())',
     'test_runtime_release.RuntimeReleaseTests.test_swap_is_atomic'),
    ('runtime-upgrade-swap-undo', 'runtime_release.py',
     '            os.replace(original, wrapper)', '            pass',
     'test_runtime_release.RuntimeReleaseTests.test_receipt_failure_after_swap_restores_wrapper'),
    ('runtime-upgrade-staged-proof', 'runtime_release.py',
     "        if selection.get('selection') != 'reviewed_fork':", '        if False:',
     'test_runtime_release.RuntimeReleaseTests.test_staging_failure_leaves_no_trace'),
    ('upgrade-artifact-absolute-path', 'runtime_release.py',
     '    if not path.is_absolute():', '    if False:',
     'test_runtime_release.RuntimeReleaseTests.test_upgrade_artifact_refuses_relative_path'),
    ('upgrade-artifact-regular-file', 'runtime_release.py',
     '    if path.is_symlink() or not path.is_file():', '    if False:',
     'test_runtime_release.RuntimeReleaseTests.test_upgrade_artifact_refuses_symlink'),
    ('upgrade-artifact-digest-differs', 'runtime_release.py',
     '    if new_sha == old_sha:', '    if False:',
     'test_runtime_release.RuntimeReleaseTests.test_upgrade_artifact_refuses_digest_equal_to_the_running_one'),
    ('upgrade-artifact-digest-matches', 'runtime_release.py',
     '    if activate.sha(data) != new_sha:', '    if False:',
     'test_runtime_release.RuntimeReleaseTests.test_upgrade_artifact_refuses_wrong_new_digest'),
    ('upgrade-artifact-staged-bytes', 'runtime_release.py',
     '        if name not in contents or not same_file(new / name, *contents[name], owner_uid):',
     '        if name not in contents:',
     'test_runtime_release.RuntimeReleaseTests.test_a_torn_staged_file_is_refused'),
    ('upgrade-artifact-keep-earlier-release', 'runtime_release.py',
     '    staged = [new / name for name in RELEASE_FILES if name not in kept]',
     '    staged = [new / name for name in RELEASE_FILES]',
     'test_runtime_release.RuntimeReleaseTests.test_a_failed_second_try_keeps_the_release_that_was_there'),
    ('runtime-cleanup-receipt-first', 'runtime_release.py',
     '    activate.save_receipt(receipt_path, receipt)\n    for path, record in records.items():',
     '    for path, record in records.items():',
     'test_runtime_release.RuntimeReleaseTests.test_rollback_works_after_a_power_loss_in_the_cleanup'),
    ('runtime-release-directory-mode', 'runtime_release.py',
     '    os.chmod(new, 0o755)', '    pass',
     'test_runtime_release.RuntimeReleaseTests.test_the_service_user_can_enter_the_release_whatever_the_umask'),
    ('runtime-switch-written-first', 'runtime_release.py',
     "        activate.save_receipt(receipt_path, receipt | {'pending_switch': pending})", '        pass',
     'test_runtime_release.RuntimeReleaseTests.test_rollback_works_after_a_power_loss_right_after_the_switch'),
    ('runtime-switch-foreign-wrapper', 'runtime_release.py',
     "    elif current != rebaseline.without_device(receipt['files'][str(wrapper)]):", '    elif False:',
     'test_runtime_release.RuntimeReleaseTests.test_an_interrupted_switch_to_a_foreign_wrapper_is_refused'),
    ('runtime-rollback-recorded-upgrade', 'runtime_release.py',
     "    if last.get('operation') not in SWAP_OPERATIONS or last.get('to_release') != str(current):",
     '    if False:',
     'test_runtime_release.RuntimeReleaseTests.test_rollback_refuses_twice'),
    ('rebaseline-package-bytes', 'rebaseline.py',
     "    if runtime.digest(package) != package_sha or package_sha != config.get('baseline_sha256'):",
     '    if False:',
     'test_rebaseline.RebaselineTests.test_changed_package_bytes_require_reviewed_rebuild'),
    ('rebaseline-device-consistency', 'rebaseline.py',
     '    if len(set(moves.values())) != len(moves):', '    if False:',
     'test_rebaseline.RebaselineTests.test_one_file_on_another_device_is_refused'),
    ('rebaseline-receipt-identity', 'rebaseline.py',
     '        if without_device(current) != without_device(record):', '        if False:',
     'test_rebaseline.RebaselineTests.test_owned_file_inode_drift_is_refused'),
    ('backup-expiry-pre-unlink-journal', 'expire_backup.py',
     '        persist_expiration_intent(receipt_path, receipt)', '        pass',
     'test_expire_backup.ExpirationTests.test_post_unlink_save_failure_retains_durable_intent_and_reconciles'),
    ('backup-expiry-early', 'expire_backup.py',
     '    if now_utc() < parse_time(deadline):', '    if False:',
     'test_expire_backup.ExpirationTests.test_expired_owned_backup_fires_and_refuses_foreign_or_early'),
    ('backup-expiry-ownership', 'expire_backup.py',
     "    if actual != entry.get('identity') or actual['uid'] != owner_uid or actual['mode'] != 0o600:",
     '    if False:',
     'test_expire_backup.ExpirationTests.test_expired_owned_backup_fires_and_refuses_foreign_or_early'),
    ('backup-expiry-receipt', 'expire_backup.py',
     "    if record['uid'] != owner_uid or record['mode'] != 0o600:", '    if False:',
     'test_expire_backup.ExpirationTests.test_expired_owned_backup_fires_and_refuses_foreign_or_early'),
    ('kernel-artifact-seals', 'preflight_artifact.py',
     '        kernel_seal(descriptor)', '        pass',
     'test_sealed_artifact.SealedArtifactTests.test_kernel_seals_hold_when_python_does_not_export_constants'),
    ('native-config-ancestor', 'activate.py',
     '            if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, service_uid)\n                    or info.st_mode & 0o022):',
     '            if False:',
     'test_activation.OwnedFileTests.test_native_config_uses_declared_service_owner_and_refuses_writable_parent'),
    ('manifest-file-mode', 'activate.py',
     '        if mode != required_mode:', '        if False:',
     'test_activation.OwnedFileTests.test_bundle_refuses_special_or_writable_manifest_modes'),
    ('build-tree-binding', '../scripts/build-activation-release.sh',
     '[ "$source_tree" = "$2" ] ||', 'true ||',
     'test_build_attribution.BuildAttributionTests.test_unreviewed_tree_and_dirty_source_are_refused_before_output'),
    ('build-clean-source', '../scripts/build-activation-release.sh',
     '[ -z "$(git status --porcelain --untracked-files=all)" ] ||', 'true ||',
     'test_build_attribution.BuildAttributionTests.test_unreviewed_tree_and_dirty_source_are_refused_before_output'),
    ('backup-before-sensitive-bytes', 'activate.py',
     "        record('incomplete_dump')  # durable owner journal MUST precede any sensitive dump bytes",
     '        pass',
     'test_activation.OwnedFileTests.test_failed_dump_and_readback_retain_positive_partial_backup_receipt'),
    ('unsafe-contract-refusal', 'divert_runtime.py',
     '    except contract.ContractDrift:', '    except RuntimeError:',
     'test_divert_runtime.DivertRuntimeTests.test_actual_writable_dropin_refuses_even_when_vendor_unit_changed'),
    ('rollback-file-ownership', 'activate.py',
     "    if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid\n            or identity(path) != record):", "    if False:",
     'test_activation.OwnedFileTests.test_changed_or_replaced_file_is_never_deleted'),
    ('rollback-before-interruption', 'activate.py',
     "or identity(PACKAGE) != wrapper:", "or False:",
     'test_activation.OwnedFileTests.test_rollback_refuses_changed_wrapper_before_interrupting'),
    ('argv-passthrough', 'divert_runtime.py',
     "    return ['/usr/bin/lldap', *arguments]", "    return ['/usr/bin/lldap', 'run']",
     'test_divert_runtime.DivertRuntimeTests.test_argv_is_passed_through_exactly'),
    ('dropin-contract', 'runtime.py',
     '    if observed != expected:', '    if False:',
     'test_runtime.RuntimeSelectionTests.test_dropin_addition_removal_and_content_drift_refuse_execution'),
    ('selector-package-bytes', 'runtime.py',
     "        if digest(package) != config['baseline_sha256']:", '        if False:',
     'test_runtime.RuntimeSelectionTests.test_version_bump_with_changed_bytes_falls_back_to_package'),
    ('selector-version-only-keeps-fork', 'runtime.py',
     "        if digest(package) != config['baseline_sha256']:",
     "        if package_version != config['baseline_package_version'] or digest(package) != config['baseline_sha256']:",
     'test_runtime.RuntimeSelectionTests.test_version_only_bump_with_identical_bytes_unit_and_dropins_keeps_fork'),
    ('selector-version-bump-dropin', 'runtime.py',
     '    if observed != expected:', '    if False:',
     'test_runtime.RuntimeSelectionTests.test_version_bump_with_changed_dropin_or_unit_never_keeps_fork'),
    ('unit-drift', 'runtime.py',
     "if digest(vendor_unit) != expected_unit or overridden:", "if False:",
     'test_runtime.RuntimeSelectionTests.test_unit_drift_refuses_even_package_fallback'),
    ('ancestor-trust', 'runtime.py',
     '        trusted_ancestors(path, owner_uid, trust_root)', '        pass',
     'test_runtime.RuntimeSelectionTests.test_writable_or_symlink_ancestor_refuses_execution'),
    ('directory-modes', 'prepare.py',
     '        directory.chmod(0o755)', '        pass',
     'test_prepare.PreparationTests.test_directory_modes_and_manifest_ignore_permissive_umask'),
)


def main():
    subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', str(HERE),
                    '-p', 'test_*.py', '-q'], check=True)
    for name, filename, before, after, test in CASES:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / 'overlay'
            shutil.copytree(HERE, source, ignore=shutil.ignore_patterns('__pycache__'))
            shutil.copytree(HERE.parent / 'scripts', source.parent / 'scripts')
            path = source / filename
            text = path.read_text()
            if text.count(before) != 1:
                raise RuntimeError('Mutation anchor is not unique: ' + name)
            path.write_text(text.replace(before, after))
            result = subprocess.run([sys.executable, '-m', 'unittest', test],
                                    cwd=source, capture_output=True, text=True)
            evidence = result.stdout + result.stderr
            if (result.returncode == 0 or 'FAILED (failures=' not in evidence
                    or 'AssertionError' not in evidence):
                raise RuntimeError('Mutation did not fail behaviorally: ' + name + '\n' + evidence)
            print(name + ': KILLED by behavioral assertion', flush=True)


if __name__ == '__main__':
    main()
