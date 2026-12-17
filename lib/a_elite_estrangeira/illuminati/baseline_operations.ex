defmodule AEliteEstrangeira.Illuminati.BaselineOperations do
  @moduledoc """
  Deterministic firmware, media disposal, provisioning,
  baseline, metric, monitoring and mitigation decision.

  Read-only memory boots the system and firmware is the
  controlling program between hardware and software, held
  in non-volatile storage and updated infrequently. A
  one-time programmable part cannot serve firmware that
  needs ongoing updates, erasable parts can be rewritten,
  and block-erasable flash trades byte access for speed.

  Sanitization matches the media. One overwrite pass is
  enough for magnetic media and degaussing erases it at
  the cost of the drive itself. Flash remanence survives
  degaussing and can survive sector overwrites through
  write amplification, so encryption from the start, a
  device secure-erase command or destruction decides;
  a trim hint alone never proves erasure and bad blocks
  can keep remnants. Write-once media cannot be
  overwritten or degaussed, so destruction decides.

  Provisioning prepares a user, service or system for
  deployment with security baked in, through baselines
  and configuration management. A baseline starts from
  consensus guidance, is tailored and tested for the
  local system, and keeps only the minimum necessary
  services and applications, so a later flaw in a removed
  component finds nothing to exploit. Metrics complement
  risk decisions by showing whether posture improves and
  where to invest next, without pretending historical
  certainty. Continuous monitoring replaces the stale
  point-in-time snapshot and only counts when findings
  close into improvement. Standards enter as mapped
  requirements or guidance with applicability assessed,
  and the strongest simple mitigations come first:
  application allowlisting, application and operating
  system patching, and restricted administration.

  Ownership follows every account, application, data set,
  service and system through planning, provisioning,
  operation and decommissioning. Planning makes risk and
  usability decisions before exposure exists. A baseline
  is consistent across the estate and shortens recovery.
  Approval alone never proves a configuration stayed put:
  technical monitoring watches users, services, ports,
  applications and binaries, archives snapshots, diffs
  them over time and alerts on security-relevant change,
  approved or not. Operation is the longest phase, so
  change, patching, vulnerability management, assessment,
  prevention and detection stay current for routine and
  abnormal change alike, holding the known good state.
  Identifiers are hashed only and counts stay integers.

  An asset that is not known cannot be baselined, patched
  or monitored, so hardware and software inventory comes
  before maintenance. A manual spreadsheet breaks at
  software scale and misses embedded, network, building
  and physical security devices that speak on the network.
  Active discovery stimulates endpoints, with more than
  one stimulus for hardened hosts, and passive discovery
  watches traffic for unknown addresses and applications
  on locked down or idle hosts where scanning is not
  authorized. Software tracking names the vulnerable
  services and versions running, through authenticated
  scans or a scoped agent, because passive observation
  alone misses idle software. Monitoring and assessment
  stay routine and continuous, never a stale snapshot.
  Decommissioning removes a system, application, user or
  data set from production: media is wiped rather than
  merely formatted, printers count as systems, access
  ends with employment, ownership transfers, and data
  past retention is removed from every copy and backup.

  Change control keeps necessary change from degrading
  the secure baseline. Stakeholders are notified, the
  change is documented with its justification and
  trade-off, security impact is assessed, and a board
  beyond the requester reviews, approves and schedules
  it to limit wider impact. A failback plan returns to
  the prior state when the change misbehaves. The change
  is formally tested, recorded in the change register,
  reflected in current documentation and reported by
  outcome, success or failure alike. Executing a change
  the board never approved is denied, not held.

  Patch management is routine change at volume. A
  maintenance window is agreed in advance, an accelerated
  path is pre-reviewed for a patch too critical to wait,
  and the testing level is a risk decision because
  testing delays deployment while untested patching and
  late patching both carry risk. Deployment phases from
  least critical to most critical, or automates only
  with the risk accepted. The cycle identifies, tests,
  deploys and verifies, and verification takes a second
  opinion beyond the patch console so missed systems and
  missed patches surface. A named owner runs the cycle.

  Vulnerability scanning enumerates known flaws and
  checks patch deployment independently. Client-side
  flaws need authenticated scanning to read installed
  versions. Scanning alone changes nothing: management
  prioritizes remediation, assigns owners and due dates,
  tracks overdue findings and retests closure, so a
  clean scan never proves the estate secure.
  """

  @kinds [
    :firmware,
    :media_disposal,
    :provisioning,
    :configuration_baseline,
    :security_metric,
    :continuous_monitoring,
    :standards_mapping,
    :mitigation_priority,
    :lifecycle_ownership,
    :configuration_change,
    :baseline_monitoring,
    :operational_maintenance,
    :asset_inventory,
    :discovery_coverage,
    :software_inventory,
    :decommissioning,
    :change_control,
    :patch_management,
    :vulnerability_management
  ]
  @memory_types [:rom, :prom, :eprom, :eeprom, :flash, :programmable_logic]
  @media [:magnetic, :flash, :solid_state, :worm, :optical, :paper]
  @methods [
    :none,
    :overwrite,
    :degauss,
    :secure_erase,
    :key_destruction,
    :trim,
    :destruction
  ]
  @destinations [:internal_same_class, :internal_lower_class, :external, :disposal]
  @provisioning_targets [:user, :service, :system, :application, :data]
  @standard_kinds [:requirement, :guidance, :protocol]
  @boolean_fields [
    :boot_required,
    :update_needed,
    :update_planned,
    :update_verified,
    :infrequent_update,
    :sensitive,
    :encrypted_from_start,
    :reuse_intended,
    :disposal_verified,
    :bad_blocks_possible,
    :physical_damage,
    :security_baked_in,
    :planning_carried,
    :baseline_applied,
    :configuration_managed,
    :tested_before_deployment,
    :operational_gate,
    :consensus_source,
    :tailored,
    :tested,
    :minimum_necessary,
    :unrequired_removed,
    :unknown_flaws_assumed,
    :drift_monitored,
    :meaningful,
    :trend_shown,
    :decision_linked,
    :uncertainty_acknowledged,
    :sole_risk_basis,
    :near_real_time,
    :improvement_loop,
    :repeated_finding_escalated,
    :metrics_coupled,
    :applicability_assessed,
    :risk_assessment_linked,
    :audit_ready,
    :deviation_expires,
    :application_allowlisting,
    :application_patching,
    :operating_system_patching,
    :admin_restricted,
    :consistent_configuration,
    :recovery_time_reduced,
    :owner_assigned,
    :planning_security,
    :provisioning_security,
    :operating_security,
    :decommissioning_security,
    :risk_decisions_documented,
    :usability_balanced,
    :change_approved,
    :technical_monitoring,
    :unauthorized_change_detected,
    :change_reviewed,
    :security_impact_assessed,
    :rollback_ready,
    :users_watched,
    :services_watched,
    :ports_watched,
    :applications_watched,
    :binaries_watched,
    :snapshots_archived,
    :diff_reviewed,
    :alerting_enabled,
    :change_managed,
    :patching_current,
    :vulnerability_managed,
    :assessment_current,
    :prevention_active,
    :detection_active,
    :routine_change_reviewed,
    :abnormal_change_reviewed,
    :known_good_state,
    :inventory_automated,
    :hardware_tracked,
    :software_tracked,
    :embedded_devices_tracked,
    :network_devices_tracked,
    :physical_security_devices_tracked,
    :patch_coverage_linked,
    :baseline_coverage_linked,
    :unknown_asset_alerting,
    :spreadsheet_only,
    :active_discovery,
    :passive_discovery,
    :multiple_stimuli,
    :unknown_ip_alerting,
    :unknown_mac_alerting,
    :application_fingerprinting,
    :scanning_authorized,
    :idle_hosts_covered,
    :locked_down_hosts_covered,
    :authenticated_scans,
    :agent_coverage,
    :vulnerable_services_tracked,
    :versions_tracked,
    :patch_requirements_tracked,
    :idle_software_covered,
    :admin_privilege_scoped,
    :data_wiped,
    :format_only,
    :printer_included,
    :access_revoked,
    :data_transferred,
    :retention_expired_removed,
    :backups_purged,
    :stakeholders_notified,
    :change_documented,
    :justification_reviewed,
    :board_reviewed,
    :board_approved,
    :schedule_agreed,
    :formally_tested,
    :failback_documented,
    :change_registered,
    :documentation_updated,
    :outcome_reported,
    :change_executed,
    :maintenance_window_agreed,
    :accelerated_path_defined,
    :risk_based_testing,
    :patch_tested,
    :phased_deployment,
    :least_critical_first,
    :automated_deployment,
    :automation_risk_accepted,
    :critical_patch,
    :outside_window,
    :outside_window_approved,
    :stability_balanced,
    :patch_identified,
    :patch_deployed,
    :patch_verified,
    :verification_independent,
    :patch_owner_assigned,
    :systems_missed,
    :authenticated_scanning,
    :client_side_in_scope,
    :findings_prioritized,
    :remediation_owned,
    :remediation_dated,
    :overdue_tracked,
    :closure_retested,
    :scan_only
  ]
  @max_records 64
  @max_days 36_500

  @spec evaluate(map()) :: {:ok, map()} | {:error, :invalid_request}
  def evaluate(%{} = request) do
    records = Map.get(request, :records)

    with true <- is_list(records) and records != [] and length(records) <= @max_records,
         true <- Enum.all?(records, &valid_record?/1) do
      evaluated = Enum.map(records, &evaluate_record/1)

      {:ok,
       %{
         records: evaluated,
         summary: %{
           total: length(evaluated),
           allowed: count_decision(evaluated, :allow),
           held: count_decision(evaluated, :hold),
           denied: count_decision(evaluated, :deny),
           sensitive: Enum.count(evaluated, & &1.sensitive),
           external: Enum.count(evaluated, &(&1.destination == :external))
         }
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  defp valid_record?(%{} = record) do
    Map.get(record, :kind) in @kinds and
      Map.get(record, :memory_type, :flash) in @memory_types and
      Map.get(record, :media, :magnetic) in @media and
      Map.get(record, :method, :none) in @methods and
      Map.get(record, :destination, :disposal) in @destinations and
      Map.get(record, :target, :system) in @provisioning_targets and
      Map.get(record, :standard_kind, :guidance) in @standard_kinds and
      Enum.all?(@boolean_fields, fn field -> is_boolean(Map.get(record, field, false)) end) and
      valid_days?(Map.get(record, :update_interval_days, 0)) and
      valid_days?(Map.get(record, :monitoring_interval_days, 0)) and
      valid_days?(Map.get(record, :patch_days, 0)) and
      valid_days?(Map.get(record, :overwrite_passes, 0))
  end

  defp valid_record?(_record), do: false

  defp valid_days?(days), do: is_integer(days) and days >= 0 and days <= @max_days

  defp evaluate_record(record) do
    reasons =
      []
      |> firmware_reasons(record)
      |> media_disposal_reasons(record)
      |> provisioning_reasons(record)
      |> baseline_reasons(record)
      |> metric_reasons(record)
      |> monitoring_reasons(record)
      |> standards_reasons(record)
      |> mitigation_reasons(record)
      |> lifecycle_reasons(record)
      |> configuration_change_reasons(record)
      |> baseline_monitoring_reasons(record)
      |> operational_maintenance_reasons(record)
      |> asset_inventory_reasons(record)
      |> discovery_coverage_reasons(record)
      |> software_inventory_reasons(record)
      |> decommissioning_reasons(record)
      |> change_control_reasons(record)
      |> patch_management_reasons(record)
      |> vulnerability_management_reasons(record)

    %{
      kind: record.kind,
      sensitive: Map.get(record, :sensitive, false),
      destination: Map.get(record, :destination, :disposal),
      decision: decide(reasons),
      reasons: reasons,
      score: max(0, 100 - 10 * length(reasons))
    }
  end

  defp firmware_reasons(reasons, %{kind: :firmware} = record) do
    memory = Map.get(record, :memory_type, :flash)

    reasons
    |> add_if(
      Map.get(record, :update_needed, false) and memory in [:rom, :prom],
      :immutable_firmware_update
    )
    |> add_if(
      Map.get(record, :update_planned, false) and not Map.get(record, :update_verified, false),
      :firmware_update_unverified
    )
    |> add_if(
      Map.get(record, :boot_required, false) and memory == :programmable_logic and
        not Map.get(record, :update_verified, false),
      :boot_logic_unverified
    )
    |> add_unless(Map.get(record, :infrequent_update, false), :firmware_churn)
  end

  defp firmware_reasons(reasons, _record), do: reasons

  defp media_disposal_reasons(reasons, %{kind: :media_disposal} = record) do
    media = Map.get(record, :media, :magnetic)
    method = Map.get(record, :method, :none)
    sensitive = Map.get(record, :sensitive, false)
    destination = Map.get(record, :destination, :disposal)
    flash_like = media in [:flash, :solid_state]
    write_once = media in [:worm, :optical, :paper]

    reasons
    |> add_if(method == :none, :media_unsanitized)
    |> add_if(method == :trim, :trim_not_erasure)
    |> add_if(method == :degauss and (flash_like or write_once), :degauss_ineffective)
    |> add_if(method == :overwrite and write_once, :write_once_not_overwritable)
    |> add_if(
      method == :overwrite and flash_like and sensitive and destination == :external,
      :flash_overwrite_unreliable
    )
    |> add_if(
      method == :overwrite and flash_like and not sensitive,
      :flash_overwrite_unverified
    )
    |> add_if(
      method == :overwrite and media == :magnetic and
        Map.get(record, :overwrite_passes, 0) == 0,
      :overwrite_pass_missing
    )
    |> add_if(
      method == :degauss and media == :magnetic and Map.get(record, :reuse_intended, false),
      :degaussed_media_unusable
    )
    |> add_if(
      method == :secure_erase and Map.get(record, :physical_damage, false),
      :secure_erase_incomplete
    )
    |> add_if(
      method == :secure_erase and Map.get(record, :bad_blocks_possible, false) and
        not Map.get(record, :encrypted_from_start, false),
      :bad_block_remnants
    )
    |> add_if(
      method == :key_destruction and not Map.get(record, :encrypted_from_start, false),
      :unencrypted_key_destruction
    )
    |> add_if(
      sensitive and destination == :external and method in [:overwrite, :trim] and flash_like,
      :external_flash_release
    )
    |> add_unless(Map.get(record, :disposal_verified, false), :disposal_unverified)
  end

  defp media_disposal_reasons(reasons, _record), do: reasons

  defp provisioning_reasons(reasons, %{kind: :provisioning} = record) do
    reasons
    |> add_unless(Map.get(record, :security_baked_in, false), :security_not_baked_in)
    |> add_unless(Map.get(record, :planning_carried, false), :planning_dropped)
    |> add_unless(Map.get(record, :baseline_applied, false), :baseline_unapplied)
    |> add_unless(Map.get(record, :configuration_managed, false), :configuration_unmanaged)
    |> add_unless(Map.get(record, :tested_before_deployment, false), :deployment_untested)
    |> add_unless(Map.get(record, :operational_gate, false), :operational_gate_missing)
  end

  defp provisioning_reasons(reasons, _record), do: reasons

  defp baseline_reasons(reasons, %{kind: :configuration_baseline} = record) do
    reasons
    |> add_unless(Map.get(record, :consensus_source, false), :baseline_from_scratch)
    |> add_unless(Map.get(record, :tailored, false), :baseline_untailored)
    |> add_unless(Map.get(record, :tested, false), :baseline_untested)
    |> add_unless(Map.get(record, :minimum_necessary, false), :services_excessive)
    |> add_unless(Map.get(record, :unrequired_removed, false), :unrequired_components_kept)
    |> add_unless(Map.get(record, :unknown_flaws_assumed, false), :patched_assumed_safe)
    |> add_unless(Map.get(record, :drift_monitored, false), :configuration_drift_unwatched)
    |> add_unless(
      Map.get(record, :consistent_configuration, false),
      :baseline_inconsistent
    )
    |> add_unless(Map.get(record, :recovery_time_reduced, false), :recovery_not_shortened)
  end

  defp baseline_reasons(reasons, _record), do: reasons

  defp metric_reasons(reasons, %{kind: :security_metric} = record) do
    reasons
    |> add_unless(Map.get(record, :meaningful, false), :metric_meaningless)
    |> add_unless(Map.get(record, :trend_shown, false), :metric_trend_missing)
    |> add_unless(Map.get(record, :decision_linked, false), :metric_decision_unlinked)
    |> add_unless(
      Map.get(record, :uncertainty_acknowledged, false),
      :metric_uncertainty_hidden
    )
    |> add_if(Map.get(record, :sole_risk_basis, false), :metric_replaces_risk)
  end

  defp metric_reasons(reasons, _record), do: reasons

  defp monitoring_reasons(reasons, %{kind: :continuous_monitoring} = record) do
    interval = Map.get(record, :monitoring_interval_days, 0)

    reasons
    |> add_unless(Map.get(record, :near_real_time, false), :monitoring_snapshot_only)
    |> add_if(interval == 0 or interval > 7, :monitoring_interval_stale)
    |> add_unless(Map.get(record, :improvement_loop, false), :monitoring_without_improvement)
    |> add_unless(
      Map.get(record, :repeated_finding_escalated, false),
      :repeated_finding_unescalated
    )
    |> add_unless(Map.get(record, :metrics_coupled, false), :monitoring_metrics_uncoupled)
  end

  defp monitoring_reasons(reasons, _record), do: reasons

  defp standards_reasons(reasons, %{kind: :standards_mapping} = record) do
    reasons
    |> add_unless(Map.get(record, :applicability_assessed, false), :applicability_unassessed)
    |> add_unless(
      Map.get(record, :risk_assessment_linked, false),
      :controls_not_risk_selected
    )
    |> add_if(
      Map.get(record, :standard_kind, :guidance) == :requirement and
        not Map.get(record, :audit_ready, false),
      :requirement_unauditable
    )
    |> add_unless(Map.get(record, :deviation_expires, false), :deviation_unbounded)
  end

  defp standards_reasons(reasons, _record), do: reasons

  defp mitigation_reasons(reasons, %{kind: :mitigation_priority} = record) do
    reasons
    |> add_unless(
      Map.get(record, :application_allowlisting, false),
      :application_allowlisting_missing
    )
    |> add_unless(Map.get(record, :application_patching, false), :application_patching_stale)
    |> add_unless(
      Map.get(record, :operating_system_patching, false),
      :operating_system_patching_stale
    )
    |> add_if(
      Map.get(record, :operating_system_patching, false) and
        Map.get(record, :patch_days, 0) > 2,
      :extreme_risk_patch_late
    )
    |> add_unless(Map.get(record, :admin_restricted, false), :admin_unrestricted)
  end

  defp mitigation_reasons(reasons, _record), do: reasons

  defp lifecycle_reasons(reasons, %{kind: :lifecycle_ownership} = record) do
    reasons
    |> add_unless(Map.get(record, :owner_assigned, false), :lifecycle_owner_missing)
    |> add_unless(Map.get(record, :planning_security, false), :planning_without_security)
    |> add_unless(
      Map.get(record, :provisioning_security, false),
      :provisioning_without_security
    )
    |> add_unless(Map.get(record, :operating_security, false), :operation_without_security)
    |> add_unless(
      Map.get(record, :decommissioning_security, false),
      :decommissioning_without_security
    )
    |> add_unless(
      Map.get(record, :risk_decisions_documented, false),
      :risk_decisions_undocumented
    )
    |> add_unless(Map.get(record, :usability_balanced, false), :usability_unbalanced)
  end

  defp lifecycle_reasons(reasons, _record), do: reasons

  defp configuration_change_reasons(reasons, %{kind: :configuration_change} = record) do
    reasons
    |> add_unless(Map.get(record, :change_approved, false), :change_unapproved)
    |> add_unless(Map.get(record, :technical_monitoring, false), :change_unmonitored)
    |> add_if(
      Map.get(record, :unauthorized_change_detected, false) and
        not Map.get(record, :change_reviewed, false),
      :unauthorized_change_unreviewed
    )
    |> add_unless(
      Map.get(record, :security_impact_assessed, false),
      :change_impact_unassessed
    )
    |> add_unless(Map.get(record, :rollback_ready, false), :change_rollback_unready)
  end

  defp configuration_change_reasons(reasons, _record), do: reasons

  defp baseline_monitoring_reasons(reasons, %{kind: :baseline_monitoring} = record) do
    interval = Map.get(record, :monitoring_interval_days, 0)

    reasons
    |> add_unless(Map.get(record, :users_watched, false), :baseline_users_unwatched)
    |> add_unless(Map.get(record, :services_watched, false), :baseline_services_unwatched)
    |> add_unless(Map.get(record, :ports_watched, false), :baseline_ports_unwatched)
    |> add_unless(
      Map.get(record, :applications_watched, false),
      :baseline_applications_unwatched
    )
    |> add_unless(Map.get(record, :binaries_watched, false), :baseline_binaries_unwatched)
    |> add_unless(Map.get(record, :snapshots_archived, false), :baseline_snapshots_unarchived)
    |> add_unless(Map.get(record, :diff_reviewed, false), :baseline_diff_unreviewed)
    |> add_unless(Map.get(record, :alerting_enabled, false), :baseline_change_unalerted)
    |> add_if(interval == 0 or interval > 30, :baseline_report_stale)
  end

  defp baseline_monitoring_reasons(reasons, _record), do: reasons

  defp operational_maintenance_reasons(reasons, %{kind: :operational_maintenance} = record) do
    reasons
    |> add_unless(Map.get(record, :change_managed, false), :operations_change_unmanaged)
    |> add_unless(Map.get(record, :patching_current, false), :operations_patching_stale)
    |> add_unless(
      Map.get(record, :vulnerability_managed, false),
      :operations_vulnerabilities_unmanaged
    )
    |> add_unless(Map.get(record, :assessment_current, false), :operations_assessment_stale)
    |> add_unless(Map.get(record, :prevention_active, false), :operations_prevention_inactive)
    |> add_unless(Map.get(record, :detection_active, false), :operations_detection_inactive)
    |> add_unless(
      Map.get(record, :routine_change_reviewed, false),
      :routine_change_unreviewed
    )
    |> add_unless(
      Map.get(record, :abnormal_change_reviewed, false),
      :abnormal_change_unreviewed
    )
    |> add_unless(Map.get(record, :known_good_state, false), :known_good_state_lost)
  end

  defp operational_maintenance_reasons(reasons, _record), do: reasons

  defp asset_inventory_reasons(reasons, %{kind: :asset_inventory} = record) do
    interval = Map.get(record, :monitoring_interval_days, 0)

    reasons
    |> add_if(Map.get(record, :spreadsheet_only, false), :inventory_spreadsheet_only)
    |> add_unless(Map.get(record, :inventory_automated, false), :inventory_not_automated)
    |> add_unless(Map.get(record, :hardware_tracked, false), :hardware_untracked)
    |> add_unless(Map.get(record, :software_tracked, false), :software_untracked)
    |> add_unless(
      Map.get(record, :embedded_devices_tracked, false),
      :embedded_devices_untracked
    )
    |> add_unless(Map.get(record, :network_devices_tracked, false), :network_devices_untracked)
    |> add_unless(
      Map.get(record, :physical_security_devices_tracked, false),
      :physical_security_devices_untracked
    )
    |> add_unless(Map.get(record, :patch_coverage_linked, false), :inventory_patch_unlinked)
    |> add_unless(
      Map.get(record, :baseline_coverage_linked, false),
      :inventory_baseline_unlinked
    )
    |> add_unless(Map.get(record, :unknown_asset_alerting, false), :unknown_asset_unalerted)
    |> add_if(interval == 0 or interval > 30, :inventory_stale)
  end

  defp asset_inventory_reasons(reasons, _record), do: reasons

  defp discovery_coverage_reasons(reasons, %{kind: :discovery_coverage} = record) do
    reasons
    |> add_unless(Map.get(record, :active_discovery, false), :active_discovery_missing)
    |> add_unless(Map.get(record, :passive_discovery, false), :passive_discovery_missing)
    |> add_unless(Map.get(record, :multiple_stimuli, false), :discovery_single_stimulus)
    |> add_unless(Map.get(record, :unknown_ip_alerting, false), :unknown_ip_unalerted)
    |> add_unless(Map.get(record, :unknown_mac_alerting, false), :unknown_mac_unalerted)
    |> add_unless(
      Map.get(record, :application_fingerprinting, false),
      :application_fingerprint_missing
    )
    |> add_if(
      Map.get(record, :active_discovery, false) and
        not Map.get(record, :scanning_authorized, false),
      :discovery_unauthorized
    )
    |> add_unless(Map.get(record, :idle_hosts_covered, false), :idle_hosts_uncovered)
    |> add_unless(
      Map.get(record, :locked_down_hosts_covered, false),
      :locked_down_hosts_uncovered
    )
  end

  defp discovery_coverage_reasons(reasons, _record), do: reasons

  defp software_inventory_reasons(reasons, %{kind: :software_inventory} = record) do
    reasons
    |> add_unless(
      Map.get(record, :vulnerable_services_tracked, false),
      :vulnerable_services_untracked
    )
    |> add_unless(Map.get(record, :versions_tracked, false), :software_versions_untracked)
    |> add_unless(
      Map.get(record, :patch_requirements_tracked, false),
      :patch_requirements_untracked
    )
    |> add_if(
      not Map.get(record, :authenticated_scans, false) and
        not Map.get(record, :agent_coverage, false),
      :software_tracking_unauthenticated
    )
    |> add_unless(Map.get(record, :idle_software_covered, false), :idle_software_uncovered)
    |> add_if(
      Map.get(record, :agent_coverage, false) and
        not Map.get(record, :admin_privilege_scoped, false),
      :inventory_agent_unscoped
    )
  end

  defp software_inventory_reasons(reasons, _record), do: reasons

  defp decommissioning_reasons(reasons, %{kind: :decommissioning} = record) do
    target = Map.get(record, :target, :system)

    reasons
    |> add_if(Map.get(record, :format_only, false), :format_not_wipe)
    |> add_if(
      target in [:system, :application, :data] and not Map.get(record, :data_wiped, false),
      :decommissioning_data_unwiped
    )
    |> add_if(
      target == :system and not Map.get(record, :printer_included, false),
      :printer_decommissioning_missed
    )
    |> add_if(
      target == :user and not Map.get(record, :access_revoked, false),
      :deprovisioning_access_kept
    )
    |> add_if(
      target == :user and not Map.get(record, :data_transferred, false),
      :deprovisioning_data_untransferred
    )
    |> add_if(
      target == :data and not Map.get(record, :retention_expired_removed, false),
      :retention_expired_data_kept
    )
    |> add_unless(Map.get(record, :backups_purged, false), :decommissioning_backups_kept)
    |> add_unless(Map.get(record, :disposal_verified, false), :decommissioning_unverified)
  end

  defp decommissioning_reasons(reasons, _record), do: reasons

  defp change_control_reasons(reasons, %{kind: :change_control} = record) do
    reasons
    |> add_if(
      Map.get(record, :change_executed, false) and
        not Map.get(record, :board_approved, false),
      :unapproved_change_executed
    )
    |> add_unless(Map.get(record, :stakeholders_notified, false), :stakeholders_unnotified)
    |> add_unless(Map.get(record, :change_documented, false), :change_undocumented)
    |> add_unless(Map.get(record, :justification_reviewed, false), :justification_unreviewed)
    |> add_unless(Map.get(record, :security_impact_assessed, false), :change_impact_unassessed)
    |> add_unless(Map.get(record, :board_reviewed, false), :board_review_missing)
    |> add_unless(Map.get(record, :board_approved, false), :board_approval_missing)
    |> add_unless(Map.get(record, :schedule_agreed, false), :change_unscheduled)
    |> add_unless(Map.get(record, :formally_tested, false), :change_untested)
    |> add_unless(Map.get(record, :failback_documented, false), :failback_undocumented)
    |> add_unless(Map.get(record, :rollback_ready, false), :change_rollback_unready)
    |> add_unless(Map.get(record, :change_registered, false), :change_unregistered)
    |> add_unless(Map.get(record, :documentation_updated, false), :documentation_stale)
    |> add_unless(Map.get(record, :outcome_reported, false), :outcome_unreported)
  end

  defp change_control_reasons(reasons, _record), do: reasons

  defp patch_management_reasons(reasons, %{kind: :patch_management} = record) do
    reasons
    |> add_unless(Map.get(record, :maintenance_window_agreed, false), :patch_window_unagreed)
    |> add_if(
      Map.get(record, :critical_patch, false) and
        not Map.get(record, :accelerated_path_defined, false),
      :accelerated_path_missing
    )
    |> add_if(
      Map.get(record, :outside_window, false) and
        not Map.get(record, :outside_window_approved, false),
      :outside_window_unapproved
    )
    |> add_unless(Map.get(record, :risk_based_testing, false), :patch_testing_undecided)
    |> add_if(
      Map.get(record, :automated_deployment, false) and
        not Map.get(record, :patch_tested, false) and
        not Map.get(record, :automation_risk_accepted, false),
      :untested_automation_unaccepted
    )
    |> add_if(
      Map.get(record, :phased_deployment, false) and
        not Map.get(record, :least_critical_first, false),
      :phased_order_wrong
    )
    |> add_unless(Map.get(record, :stability_balanced, false), :patch_stability_unbalanced)
    |> add_unless(Map.get(record, :patch_identified, false), :patch_unidentified)
    |> add_unless(Map.get(record, :patch_deployed, false), :patch_undeployed)
    |> add_unless(Map.get(record, :patch_verified, false), :patch_unverified)
    |> add_unless(
      Map.get(record, :verification_independent, false),
      :patch_verification_not_independent
    )
    |> add_unless(Map.get(record, :patch_owner_assigned, false), :patch_owner_missing)
    |> add_if(Map.get(record, :systems_missed, false), :patch_systems_missed)
  end

  defp patch_management_reasons(reasons, _record), do: reasons

  defp vulnerability_management_reasons(reasons, %{kind: :vulnerability_management} = record) do
    reasons
    |> add_if(Map.get(record, :scan_only, false), :scan_without_management)
    |> add_if(
      Map.get(record, :client_side_in_scope, false) and
        not Map.get(record, :authenticated_scanning, false),
      :client_side_scan_unauthenticated
    )
    |> add_unless(Map.get(record, :findings_prioritized, false), :findings_unprioritized)
    |> add_unless(Map.get(record, :remediation_owned, false), :remediation_unowned)
    |> add_unless(Map.get(record, :remediation_dated, false), :remediation_undated)
    |> add_unless(Map.get(record, :overdue_tracked, false), :overdue_findings_untracked)
    |> add_unless(Map.get(record, :closure_retested, false), :closure_unretested)
  end

  defp vulnerability_management_reasons(reasons, _record), do: reasons

  @deny_reasons [
    :immutable_firmware_update,
    :media_unsanitized,
    :trim_not_erasure,
    :degauss_ineffective,
    :write_once_not_overwritable,
    :flash_overwrite_unreliable,
    :unencrypted_key_destruction,
    :external_flash_release,
    :security_not_baked_in,
    :metric_replaces_risk,
    :lifecycle_owner_missing,
    :unauthorized_change_unreviewed,
    :unapproved_change_executed,
    :discovery_unauthorized,
    :format_not_wipe,
    :deprovisioning_access_kept
  ]

  defp decide(reasons) do
    cond do
      Enum.any?(reasons, &(&1 in @deny_reasons)) -> :deny
      reasons == [] -> :allow
      true -> :hold
    end
  end

  defp count_decision(records, decision), do: Enum.count(records, &(&1.decision == decision))
  defp add_unless(reasons, true, _reason), do: reasons
  defp add_unless(reasons, false, reason), do: reasons ++ [reason]
  defp add_if(reasons, true, reason), do: reasons ++ [reason]
  defp add_if(reasons, false, _reason), do: reasons
end
