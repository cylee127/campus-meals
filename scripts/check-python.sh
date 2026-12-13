#!/bin/sh
# Used by the checks image, including C/E remote paths without executing SSH.
set -eu
vip_files='deploy/p7/vip/check-ingress.py deploy/p7/vip/test_configuration.py deploy/p7/vip/test_nginx_integration.py deploy/p7/vip/render.py deploy/p7/vip/preparation.py deploy/p7/vip/ingress_patch.py deploy/p7/vip/lifecycle.py deploy/p7/vip/system.py deploy/p7/vip/entry.py deploy/p7/vip/coordination.py deploy/p7/vip/stage.py deploy/p7/vip/artifact.py deploy/p7/vip/rpc.py deploy/p7/vip/remote.py deploy/p7/vip/verification.py deploy/p7/vip/pc.py deploy/p7/vip/w3.py'
release_files='deploy/p4/release.py deploy/p4/release_runtime.py deploy/p4/release_manifest.py deploy/p4/release_fixture_client.py deploy/p4/local_release_fixture.py deploy/p4/prepare.py deploy/p4/test_prepare.py deploy/p5/release_ingress.py deploy/p4/release_remote.py deploy/p4/release_guest.py deploy/p4/release_preservation.py deploy/p4/release_remote_fixture.py deploy/p4/release_settings.py deploy/p4/release_business.py'
observe_files='deploy/p6/edge_metrics.py deploy/p6/test_edge_metrics.py deploy/p6/dashboard_contract.py deploy/p6/test_nginx_metrics.py deploy/p6/rules_test.py deploy/p6/verify_local.py deploy/p6/observability_fixture_server.py deploy/p6/ops_config.py deploy/p6/test_ops_config.py deploy/p6/storage.py'
alignment_files='deploy/p8/operational_trial.py deploy/p8/baseline_refresh.py deploy/p8/staging.py deploy/p8/prepare.py deploy/p8/conditions.py deploy/p8/reset_fixture.py deploy/p8/profile_transition.py deploy/p8/local_alignment_fixture.py deploy/p8/alignment_fixture_client.py deploy/p8/remote_alignment.py deploy/p8/alignment_guest.py deploy/p8/remote_alignment_fixture.py deploy/p8/timing_manifest.py deploy/p8/timing_guest.py deploy/p8/timing_transition.py deploy/p8/timing_fixture.py'
infra_files='scripts/prepare-infra-check.py deploy/p8/loadgen_plan.py deploy/p8/growth.py'
remote_files='deploy/remote/*.py deploy/p5/staged_ingress.py'
maintenance_files='deploy/maintenance/helper_initial.py deploy/maintenance/clock_guard.py deploy/maintenance/replica_guard.py deploy/maintenance/recovery_guard.py deploy/maintenance/helper_gate.py deploy/maintenance/helper_update.py deploy/maintenance/settings_refresh.py deploy/maintenance/helper_entry.py deploy/maintenance/helper_package.py deploy/maintenance/helper_finalize.py deploy/maintenance/helper_remote.py deploy/maintenance/business_scope.py deploy/maintenance/trial_inventory.py'
replica_files='deploy/p7/replica_transition.py deploy/p7/replica_transition_guest.py deploy/p7/replica_seed_grants.py deploy/p7/replica_transition_fixture.py'
python -m ruff check app tests scenarios $vip_files $release_files $observe_files $alignment_files $infra_files $remote_files $maintenance_files $replica_files
python -m ruff format --check app tests scenarios $vip_files $release_files $observe_files $alignment_files $infra_files $remote_files $maintenance_files $replica_files
python -m mypy app scenarios
python -m mypy --platform linux --explicit-package-bases $vip_files
python -m mypy --explicit-package-bases $release_files
python -m mypy --explicit-package-bases $observe_files
python -m mypy --explicit-package-bases $alignment_files
python -m mypy $infra_files
python -m mypy --explicit-package-bases $remote_files
python -m mypy --platform linux --explicit-package-bases $maintenance_files
python -m mypy --platform linux --explicit-package-bases $replica_files
python -m pytest -q -s tests deploy/p4/test_prepare.py deploy/p6/test_edge_metrics.py deploy/p6/test_ops_config.py
