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
  Identifiers are hashed only and counts stay integers.
  """

  @kinds [
    :firmware,
    :media_disposal,
    :provisioning,
    :configuration_baseline,
    :security_metric,
    :continuous_monitoring,
    :standards_mapping,
    :mitigation_priority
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
  @provisioning_targets [:user, :service, :system, :application]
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
    :admin_restricted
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
    :metric_replaces_risk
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
