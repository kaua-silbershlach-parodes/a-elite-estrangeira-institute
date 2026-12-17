defmodule AEliteEstrangeira.Illuminati.BaselineOperationsTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.BaselineOperations

  defp firmware(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :firmware,
        memory_type: :flash,
        boot_required: true,
        update_needed: true,
        update_planned: true,
        update_verified: true,
        infrequent_update: true
      },
      overrides
    )
  end

  defp disposal(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :media_disposal,
        media: :solid_state,
        method: :secure_erase,
        destination: :external,
        sensitive: true,
        encrypted_from_start: true,
        disposal_verified: true
      },
      overrides
    )
  end

  defp provisioning(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :provisioning,
        target: :system,
        security_baked_in: true,
        planning_carried: true,
        baseline_applied: true,
        configuration_managed: true,
        tested_before_deployment: true,
        operational_gate: true
      },
      overrides
    )
  end

  defp baseline(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :configuration_baseline,
        consensus_source: true,
        tailored: true,
        tested: true,
        minimum_necessary: true,
        unrequired_removed: true,
        unknown_flaws_assumed: true,
        drift_monitored: true,
        consistent_configuration: true,
        recovery_time_reduced: true
      },
      overrides
    )
  end

  defp metric(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :security_metric,
        meaningful: true,
        trend_shown: true,
        decision_linked: true,
        uncertainty_acknowledged: true
      },
      overrides
    )
  end

  defp monitoring(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :continuous_monitoring,
        near_real_time: true,
        monitoring_interval_days: 1,
        improvement_loop: true,
        repeated_finding_escalated: true,
        metrics_coupled: true
      },
      overrides
    )
  end

  defp standards(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :standards_mapping,
        standard_kind: :requirement,
        applicability_assessed: true,
        risk_assessment_linked: true,
        audit_ready: true,
        deviation_expires: true
      },
      overrides
    )
  end

  defp mitigation(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :mitigation_priority,
        application_allowlisting: true,
        application_patching: true,
        operating_system_patching: true,
        patch_days: 2,
        admin_restricted: true
      },
      overrides
    )
  end

  defp lifecycle(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :lifecycle_ownership,
        target: :data,
        owner_assigned: true,
        planning_security: true,
        provisioning_security: true,
        operating_security: true,
        decommissioning_security: true,
        risk_decisions_documented: true,
        usability_balanced: true
      },
      overrides
    )
  end

  defp configuration_change(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :configuration_change,
        change_approved: true,
        technical_monitoring: true,
        unauthorized_change_detected: false,
        change_reviewed: true,
        security_impact_assessed: true,
        rollback_ready: true
      },
      overrides
    )
  end

  defp baseline_monitoring(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :baseline_monitoring,
        users_watched: true,
        services_watched: true,
        ports_watched: true,
        applications_watched: true,
        binaries_watched: true,
        snapshots_archived: true,
        diff_reviewed: true,
        alerting_enabled: true,
        monitoring_interval_days: 1
      },
      overrides
    )
  end

  defp maintenance(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :operational_maintenance,
        change_managed: true,
        patching_current: true,
        vulnerability_managed: true,
        assessment_current: true,
        prevention_active: true,
        detection_active: true,
        routine_change_reviewed: true,
        abnormal_change_reviewed: true,
        known_good_state: true
      },
      overrides
    )
  end

  defp asset_inventory(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :asset_inventory,
        monitoring_interval_days: 7,
        inventory_automated: true,
        hardware_tracked: true,
        software_tracked: true,
        embedded_devices_tracked: true,
        network_devices_tracked: true,
        physical_security_devices_tracked: true,
        patch_coverage_linked: true,
        baseline_coverage_linked: true,
        unknown_asset_alerting: true
      },
      overrides
    )
  end

  defp discovery_coverage(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :discovery_coverage,
        active_discovery: true,
        passive_discovery: true,
        multiple_stimuli: true,
        unknown_ip_alerting: true,
        unknown_mac_alerting: true,
        application_fingerprinting: true,
        scanning_authorized: true,
        idle_hosts_covered: true,
        locked_down_hosts_covered: true
      },
      overrides
    )
  end

  defp software_inventory(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :software_inventory,
        vulnerable_services_tracked: true,
        versions_tracked: true,
        patch_requirements_tracked: true,
        authenticated_scans: true,
        agent_coverage: true,
        idle_software_covered: true,
        admin_privilege_scoped: true
      },
      overrides
    )
  end

  defp decommissioning(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :decommissioning,
        target: :system,
        data_wiped: true,
        printer_included: true,
        access_revoked: true,
        data_transferred: true,
        retention_expired_removed: true,
        backups_purged: true,
        disposal_verified: true
      },
      overrides
    )
  end

  defp change_control(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :change_control,
        stakeholders_notified: true,
        change_documented: true,
        justification_reviewed: true,
        security_impact_assessed: true,
        board_reviewed: true,
        board_approved: true,
        schedule_agreed: true,
        formally_tested: true,
        failback_documented: true,
        rollback_ready: true,
        change_registered: true,
        documentation_updated: true,
        outcome_reported: true,
        change_executed: true
      },
      overrides
    )
  end

  defp patch_management(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :patch_management,
        maintenance_window_agreed: true,
        accelerated_path_defined: true,
        risk_based_testing: true,
        patch_tested: true,
        phased_deployment: true,
        least_critical_first: true,
        stability_balanced: true,
        patch_identified: true,
        patch_deployed: true,
        patch_verified: true,
        verification_independent: true,
        patch_owner_assigned: true,
        critical_patch: true,
        outside_window: true,
        outside_window_approved: true
      },
      overrides
    )
  end

  defp vulnerability_management(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :vulnerability_management,
        authenticated_scanning: true,
        client_side_in_scope: true,
        findings_prioritized: true,
        remediation_owned: true,
        remediation_dated: true,
        overdue_tracked: true,
        closure_retested: true
      },
      overrides
    )
  end

  test "verified flash firmware with infrequent updates is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: [], score: 100}]}} =
             BaselineOperations.evaluate(%{records: [firmware()]})
  end

  test "one-time programmable firmware cannot take ongoing updates" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [firmware(%{memory_type: :prom})]})

    assert :immutable_firmware_update in reasons
  end

  test "unverified firmware update is held" do
    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [firmware(%{update_verified: false})]})

    assert :firmware_update_unverified in reasons
  end

  test "encrypted solid state secure erase verified for release is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [disposal()]})
  end

  test "degaussing flash media is denied as ineffective" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [disposal(%{method: :degauss})]})

    assert :degauss_ineffective in reasons
  end

  test "trim hint alone never proves erasure" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [disposal(%{method: :trim})]})

    assert :trim_not_erasure in reasons
    assert :external_flash_release in reasons
  end

  test "sector overwrite of sensitive flash released externally is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [disposal(%{method: :overwrite})]})

    assert :flash_overwrite_unreliable in reasons
  end

  test "write once media cannot be overwritten" do
    record = disposal(%{media: :worm, method: :overwrite, destination: :disposal})

    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :write_once_not_overwritable in reasons
  end

  test "write once media destruction verified is allowed" do
    record = disposal(%{media: :worm, method: :destruction, destination: :disposal})

    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [record]})
  end

  test "single pass overwrite sanitizes magnetic media" do
    record =
      disposal(%{
        media: :magnetic,
        method: :overwrite,
        overwrite_passes: 1,
        destination: :internal_same_class
      })

    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [record]})
  end

  test "degaussed magnetic media cannot return to reuse" do
    record =
      disposal(%{media: :magnetic, method: :degauss, reuse_intended: true})

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :degaussed_media_unusable in reasons
  end

  test "secure erase with bad blocks and plaintext history is held" do
    record = disposal(%{bad_blocks_possible: true, encrypted_from_start: false})

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :bad_block_remnants in reasons
  end

  test "key destruction without encryption from the start is denied" do
    record = disposal(%{method: :key_destruction, encrypted_from_start: false})

    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :unencrypted_key_destruction in reasons
  end

  test "provisioning with security baked in and a gate is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [provisioning()]})
  end

  test "provisioning without baked in security is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [provisioning(%{security_baked_in: false})]})

    assert :security_not_baked_in in reasons
  end

  test "tailored tested minimum necessary baseline is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [baseline()]})
  end

  test "untailored untested baseline keeping excess services is held" do
    record = baseline(%{tailored: false, tested: false, unrequired_removed: false})

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :baseline_untailored in reasons
    assert :baseline_untested in reasons
    assert :unrequired_components_kept in reasons
  end

  test "meaningful trend metric linked to decisions is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [metric()]})
  end

  test "metric replacing risk judgment is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [metric(%{sole_risk_basis: true})]})

    assert :metric_replaces_risk in reasons
  end

  test "daily monitoring closing into improvement is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [monitoring()]})
  end

  test "quarterly snapshot monitoring without improvement is held" do
    record =
      monitoring(%{
        near_real_time: false,
        monitoring_interval_days: 90,
        improvement_loop: false
      })

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :monitoring_snapshot_only in reasons
    assert :monitoring_interval_stale in reasons
    assert :monitoring_without_improvement in reasons
  end

  test "auditable requirement mapping selected by risk is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [standards()]})
  end

  test "guidance adopted without applicability assessment is held" do
    record = standards(%{standard_kind: :guidance, applicability_assessed: false})

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :applicability_unassessed in reasons
  end

  test "four strongest mitigations in place are allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [mitigation()]})
  end

  test "late extreme risk patching and unrestricted admin are held" do
    record = mitigation(%{patch_days: 9, admin_restricted: false})

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :extreme_risk_patch_late in reasons
    assert :admin_unrestricted in reasons
  end

  test "inconsistent baseline that does not shorten recovery is held" do
    record = baseline(%{consistent_configuration: false, recovery_time_reduced: false})

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :baseline_inconsistent in reasons
    assert :recovery_not_shortened in reasons
  end

  test "owned lifecycle from planning to decommissioning is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [lifecycle()]})
  end

  test "lifecycle without an owner is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [lifecycle(%{owner_assigned: false})]})

    assert :lifecycle_owner_missing in reasons
  end

  test "planning and decommissioning without security are held" do
    record = lifecycle(%{planning_security: false, decommissioning_security: false})

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :planning_without_security in reasons
    assert :decommissioning_without_security in reasons
  end

  test "approved monitored configuration change is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [configuration_change()]})
  end

  test "unreviewed unauthorized configuration change is denied" do
    record =
      configuration_change(%{
        change_approved: false,
        unauthorized_change_detected: true,
        change_reviewed: false
      })

    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :change_unapproved in reasons
    assert :unauthorized_change_unreviewed in reasons
  end

  test "approval without technical monitoring or rollback is held" do
    record = configuration_change(%{technical_monitoring: false, rollback_ready: false})

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :change_unmonitored in reasons
    assert :change_rollback_unready in reasons
  end

  test "daily baseline monitoring with archived diffs is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [baseline_monitoring()]})
  end

  test "baseline monitoring missing ports binaries archive and alerts is held" do
    record =
      baseline_monitoring(%{
        ports_watched: false,
        binaries_watched: false,
        snapshots_archived: false,
        alerting_enabled: false,
        monitoring_interval_days: 90
      })

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :baseline_ports_unwatched in reasons
    assert :baseline_binaries_unwatched in reasons
    assert :baseline_snapshots_unarchived in reasons
    assert :baseline_change_unalerted in reasons
    assert :baseline_report_stale in reasons
  end

  test "current operational maintenance holding known good state is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [maintenance()]})
  end

  test "stale patching assessment and abnormal change review are held" do
    record =
      maintenance(%{
        patching_current: false,
        assessment_current: false,
        abnormal_change_reviewed: false,
        known_good_state: false
      })

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :operations_patching_stale in reasons
    assert :operations_assessment_stale in reasons
    assert :abnormal_change_unreviewed in reasons
    assert :known_good_state_lost in reasons
  end

  test "summary counts decisions across kinds" do
    records = [baseline(), monitoring(%{improvement_loop: false}), disposal(%{method: :trim})]

    assert {:ok, %{summary: %{total: 3, allowed: 1, held: 1, denied: 1}}} =
             BaselineOperations.evaluate(%{records: records})
  end

  test "invalid requests are rejected" do
    assert {:error, :invalid_request} = BaselineOperations.evaluate(%{records: []})

    assert {:error, :invalid_request} =
             BaselineOperations.evaluate(%{records: [%{kind: :unknown}]})

    assert {:error, :invalid_request} = BaselineOperations.evaluate(%{})

    assert {:error, :invalid_request} =
             BaselineOperations.evaluate(%{records: [mitigation(%{patch_days: -1})]})
  end

  test "automated inventory covering embedded and physical devices is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [asset_inventory()]})
  end

  test "spreadsheet inventory missing embedded devices and patch link is held" do
    record =
      asset_inventory(%{
        spreadsheet_only: true,
        inventory_automated: false,
        embedded_devices_tracked: false,
        physical_security_devices_tracked: false,
        patch_coverage_linked: false,
        monitoring_interval_days: 90
      })

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :inventory_spreadsheet_only in reasons
    assert :embedded_devices_untracked in reasons
    assert :physical_security_devices_untracked in reasons
    assert :inventory_patch_unlinked in reasons
    assert :inventory_stale in reasons
  end

  test "active and passive discovery covering locked down hosts is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [discovery_coverage()]})
  end

  test "unauthorized active discovery is denied" do
    record = discovery_coverage(%{scanning_authorized: false, passive_discovery: false})

    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :discovery_unauthorized in reasons
    assert :passive_discovery_missing in reasons
  end

  test "authenticated software inventory with scoped agent is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [software_inventory()]})
  end

  test "unauthenticated software tracking missing idle software is held" do
    record =
      software_inventory(%{
        authenticated_scans: false,
        agent_coverage: false,
        vulnerable_services_tracked: false,
        idle_software_covered: false
      })

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :software_tracking_unauthenticated in reasons
    assert :vulnerable_services_untracked in reasons
    assert :idle_software_uncovered in reasons
  end

  test "wiped decommissioning including printers and backups is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [decommissioning()]})
  end

  test "format only decommissioning is denied" do
    record = decommissioning(%{format_only: true, data_wiped: false, backups_purged: false})

    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :format_not_wipe in reasons
    assert :decommissioning_data_unwiped in reasons
    assert :decommissioning_backups_kept in reasons
  end

  test "user deprovisioning keeping access is denied" do
    record = decommissioning(%{target: :user, access_revoked: false, data_transferred: false})

    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :deprovisioning_access_kept in reasons
    assert :deprovisioning_data_untransferred in reasons
  end

  test "expired data kept past retention is held" do
    record = decommissioning(%{target: :data, retention_expired_removed: false})

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :retention_expired_data_kept in reasons
  end

  test "board approved documented change with failback is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [change_control()]})
  end

  test "executed change without board approval is denied" do
    record = change_control(%{board_reviewed: false, board_approved: false})

    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :unapproved_change_executed in reasons
    assert :board_review_missing in reasons
  end

  test "undocumented unnotified change without outcome is held" do
    record =
      change_control(%{
        change_executed: false,
        stakeholders_notified: false,
        change_documented: false,
        change_registered: false,
        documentation_updated: false,
        outcome_reported: false,
        failback_documented: false
      })

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :stakeholders_unnotified in reasons
    assert :change_undocumented in reasons
    assert :change_unregistered in reasons
    assert :documentation_stale in reasons
    assert :outcome_unreported in reasons
    assert :failback_undocumented in reasons
  end

  test "windowed phased independently verified patch cycle is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [patch_management()]})
  end

  test "critical patch without accelerated path or independent verification is held" do
    record =
      patch_management(%{
        accelerated_path_defined: false,
        outside_window_approved: false,
        verification_independent: false,
        systems_missed: true,
        patch_owner_assigned: false
      })

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :accelerated_path_missing in reasons
    assert :outside_window_unapproved in reasons
    assert :patch_verification_not_independent in reasons
    assert :patch_systems_missed in reasons
    assert :patch_owner_missing in reasons
  end

  test "untested automation without accepted risk and wrong phase order are held" do
    record =
      patch_management(%{
        automated_deployment: true,
        patch_tested: false,
        automation_risk_accepted: false,
        least_critical_first: false,
        maintenance_window_agreed: false,
        risk_based_testing: false
      })

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :untested_automation_unaccepted in reasons
    assert :phased_order_wrong in reasons
    assert :patch_window_unagreed in reasons
    assert :patch_testing_undecided in reasons
  end

  test "authenticated prioritized vulnerability management is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             BaselineOperations.evaluate(%{records: [vulnerability_management()]})
  end

  test "scan only unauthenticated client coverage without remediation is held" do
    record =
      vulnerability_management(%{
        scan_only: true,
        authenticated_scanning: false,
        findings_prioritized: false,
        remediation_owned: false,
        closure_retested: false
      })

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             BaselineOperations.evaluate(%{records: [record]})

    assert :scan_without_management in reasons
    assert :client_side_scan_unauthenticated in reasons
    assert :findings_unprioritized in reasons
    assert :remediation_unowned in reasons
    assert :closure_unretested in reasons
  end
end
