defmodule AEliteEstrangeira.Illuminati.EndpointDeviceSecurity do
  @moduledoc """
  Deterministic thin client, mobile management, laptop,
  personal device, smartphone, metadata, embedded device
  and industrial control decision.

  A thin client minimizes local complexity: a universal
  client presents applications and data that stay central,
  with central administration, patching and backup. Local
  storage and local execution stay minimal, sessions are
  server side, and the endpoint holds no sensitive data
  at rest. Deployment may reuse existing hardware, use
  simple new hardware, or use dedicated hardened hardware
  with a simplified system and no moving parts.

  Embedded variants carry patch risk. The upstream system
  patch often cannot be installed, only a vendor issued
  variant patch applies, and that variant can lag months
  behind or never be issued for findings the vendor rates
  non critical. Patch age is measured from upstream
  release, lag beyond the bound is exposure, and an
  unpatched critical finding on an embedded variant is
  denied network trust until a compensating control or
  the variant patch closes it.

  A mobile workforce reaches data beyond the perimeter,
  outside direct organizational control. Laptops are
  managed like desktops, phones and tablets need mobile
  management, and every device class is inventoried and
  managed by a platform that actually supports it.
  Unmanaged devices never receive full access.

  Outside the perimeter the host protects itself.
  Host based security, full disk encryption by default
  even when no sensitive data is intended, current
  patching and antimalware definitions, and web content
  filtering where available are required. A compromised
  laptop is a remote and then a local point of entry:
  it must not tunnel or pivot into internal systems.
  Network admission scrutinizes patch level, definition
  level and indicators of compromise before access, and
  posture failure quarantines the device.

  Personal devices exist whether sanctioned or not, so
  policy assumes corporate data reaches them. Ownership
  questions are answered before access: personal use,
  acceptable use, corporate data allowance, oversight,
  required security software and wipe rights. Encryption
  is employed where possible, an unlock code is required,
  and remote wipe capability with a tested procedure is
  implemented. Wipe is the default immediate action on
  loss or theft, even when recovery seems possible.

  Metadata discloses. Photos carry geolocation
  coordinates, documents carry author names, addresses
  and creating application versions, and all of it parses
  rapidly. Outbound files are inventoried for metadata,
  location and identity fields are stripped before
  release, and unstripped sensitive metadata is denied
  publication.

  Embedded and industrial devices are critical and often
  insecure: default vendor credentials are common,
  management tooling is lacking, patching is difficult,
  legacy systems stay unpatched, and legacy control
  protocols are cleartext with no built in security, so
  anyone who can reach the device can read, write and
  command it. Isolation historically carried the risk.
  Internet connectivity removes that isolation, and
  internet exposed devices are trivially discoverable,
  so exposure is inventoried, default credentials are
  rotated before connection, cleartext control paths are
  segmented or wrapped in encrypted authenticated
  channels, commands require authorization, and direct
  internet reachability of a control device is denied.
  Counts stay integers.

  Received files are detonated in an isolated environment
  before delivery where supported, with file type coverage
  and platform fidelity reviewed and a verdict or report
  returned; detonation complements other controls and
  never replaces them. Application allowlisting starts
  from a reviewed software inventory: known approved
  applications may execute, unknown execution is blocked
  or held for a reviewed exception, and presence on disk
  alone is reported rather than treated as execution.
  Endpoint protection is deployed and current by default:
  signature detection alone enumerates variants and loses,
  so heuristics, host intrusion prevention, allowlisting,
  removable media control and data loss prevention layer
  beside it. A bundled suite is validated for real
  capability against a dedicated product tradeoff instead
  of being presumed equivalent by name.
  """

  @kinds [
    :thin_client,
    :mobile_management,
    :laptop,
    :personal_device,
    :smartphone,
    :metadata,
    :embedded_device,
    :industrial_control,
    :malware_detonation,
    :application_allowlisting,
    :endpoint_protection,
    :cash_terminal,
    :terminal_fleet_defense
  ]
  @ownership [:corporate, :personal]
  @patch_source [:upstream, :vendor_variant]
  @boolean_fields [
    :central_applications,
    :central_data,
    :central_administration,
    :central_backup,
    :local_storage_minimal,
    :local_execution_minimal,
    :server_side_session,
    :hardened_system,
    :dedicated_hardware,
    :patch_applied,
    :patch_never_issued,
    :compensating_control,
    :inventoried,
    :managed,
    :platform_supports_class,
    :beyond_perimeter,
    :host_security,
    :full_disk_encryption,
    :definitions_current,
    :web_filtering,
    :pivot_blocked,
    :tunnel_inspected,
    :posture_checked,
    :posture_quarantine,
    :indicators_checked,
    :policy_answered,
    :corporate_data_assumed,
    :encryption_employed,
    :unlock_code_required,
    :remote_wipe_capable,
    :remote_wipe_tested,
    :wipe_default_immediate,
    :metadata_inventoried,
    :geolocation_stripped,
    :identity_stripped,
    :version_stripped,
    :release_reviewed,
    :default_credentials,
    :credentials_rotated,
    :management_tooling,
    :legacy_unpatched,
    :cleartext_protocol,
    :segmented,
    :encrypted_channel,
    :command_authorization,
    :internet_reachable,
    :exposure_inventoried,
    :isolation_verified,
    :detonation_before_delivery,
    :file_types_supported,
    :platform_fidelity_reviewed,
    :verdict_defined,
    :report_defined,
    :complementary_controls_defined,
    :inventory_reviewed,
    :approved_list_defined,
    :unknown_execution_blocked,
    :exception_reviewed,
    :execution_scoped,
    :presence_reported,
    :antimalware_deployed,
    :signature_detection,
    :heuristic_detection,
    :host_intrusion_prevention,
    :application_allowlisting_defined,
    :removable_media_controlled,
    :data_loss_prevention,
    :suite_capability_validated,
    :dedicated_tradeoff_assessed,
    :signature_only,
    :components_inventoried,
    :pin_encryption_verified,
    :vault_tamper_monitored,
    :housing_access_controlled,
    :key_control_governed,
    :removable_media_blocked,
    :boot_integrity_verified,
    :dispenser_limit_enforced,
    :unauthorized_software_blocked,
    :memory_disk_hunting,
    :operator_authentication_strong,
    :cash_reconciliation_monitored,
    :dispenser_interface_authenticated,
    :direct_interface_access_blocked,
    :diagnostic_tooling_governed,
    :remote_access_monitored,
    :transaction_anomaly_monitored,
    :fleet_alerting_centralized,
    :physical_inspection_scheduled,
    :incident_response_ready,
    :cashout_pattern_hunting
  ]
  @max_records 64
  @max_patch_lag_days 30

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
           personal: Enum.count(evaluated, &(&1.ownership == :personal)),
           vendor_variant: Enum.count(evaluated, &(&1.patch_source == :vendor_variant))
         }
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  defp valid_record?(%{} = record) do
    Map.get(record, :kind) in @kinds and
      Map.get(record, :ownership, :corporate) in @ownership and
      Map.get(record, :patch_source, :upstream) in @patch_source and
      level?(Map.get(record, :patch_lag_days, 0), 3650) and
      Enum.all?(@boolean_fields, fn field -> is_boolean(Map.get(record, field, false)) end)
  end

  defp valid_record?(_record), do: false
  defp level?(value, max), do: is_integer(value) and value >= 0 and value <= max
  defp flag(record, field), do: Map.get(record, field, false)

  defp evaluate_record(record) do
    reasons =
      []
      |> thin_reasons(record)
      |> mobile_reasons(record)
      |> laptop_reasons(record)
      |> personal_reasons(record)
      |> smartphone_reasons(record)
      |> metadata_reasons(record)
      |> embedded_reasons(record)
      |> industrial_reasons(record)
      |> detonation_reasons(record)
      |> allowlisting_reasons(record)
      |> endpoint_protection_reasons(record)
      |> cash_terminal_reasons(record)
      |> terminal_fleet_reasons(record)

    %{
      kind: record.kind,
      ownership: Map.get(record, :ownership, :corporate),
      patch_source: Map.get(record, :patch_source, :upstream),
      decision: decide(reasons),
      reasons: reasons,
      score: max(0, 100 - 10 * length(reasons))
    }
  end

  defp thin_reasons(reasons, %{kind: :thin_client} = record) do
    reasons
    |> add_unless(flag(record, :central_applications), :applications_not_central)
    |> add_unless(flag(record, :central_data), :data_not_central)
    |> add_unless(flag(record, :central_administration), :administration_not_central)
    |> add_unless(flag(record, :central_backup), :backup_not_central)
    |> add_unless(flag(record, :local_storage_minimal), :local_storage_excessive)
    |> add_unless(flag(record, :local_execution_minimal), :local_execution_excessive)
    |> add_unless(flag(record, :server_side_session), :session_not_server_side)
    |> add_unless(flag(record, :hardened_system), :system_not_hardened)
    |> patch_reasons(record)
  end

  defp thin_reasons(reasons, _record), do: reasons

  defp patch_reasons(reasons, record) do
    lag = Map.get(record, :patch_lag_days, 0)
    variant = Map.get(record, :patch_source, :upstream) == :vendor_variant

    reasons
    |> add_if(variant and lag > @max_patch_lag_days, :vendor_patch_lag_excessive)
    |> add_if(
      variant and not flag(record, :patch_applied) and
        not flag(record, :compensating_control),
      :variant_patch_unapplied
    )
    |> add_if(
      flag(record, :patch_never_issued) and not flag(record, :compensating_control),
      :patch_never_issued_unmitigated
    )
  end

  defp mobile_reasons(reasons, %{kind: :mobile_management} = record) do
    reasons
    |> add_unless(flag(record, :inventoried), :device_uninventoried)
    |> add_unless(flag(record, :managed), :device_unmanaged)
    |> add_unless(flag(record, :platform_supports_class), :platform_class_unsupported)
    |> add_if(
      flag(record, :beyond_perimeter) and not flag(record, :host_security),
      :beyond_perimeter_unprotected
    )
    |> add_unless(flag(record, :policy_answered), :ownership_policy_unanswered)
  end

  defp mobile_reasons(reasons, _record), do: reasons

  defp laptop_reasons(reasons, %{kind: :laptop} = record) do
    reasons
    |> add_unless(flag(record, :host_security), :host_security_absent)
    |> add_unless(flag(record, :full_disk_encryption), :disk_unencrypted)
    |> add_unless(flag(record, :patch_applied), :laptop_unpatched)
    |> add_unless(flag(record, :definitions_current), :definitions_stale)
    |> add_unless(flag(record, :web_filtering), :web_filtering_absent)
    |> add_unless(flag(record, :pivot_blocked), :pivot_open)
    |> add_unless(flag(record, :tunnel_inspected), :tunnel_uninspected)
    |> add_unless(flag(record, :posture_checked), :posture_unchecked)
    |> add_unless(flag(record, :posture_quarantine), :posture_failure_admitted)
    |> add_unless(flag(record, :indicators_checked), :indicators_unchecked)
    |> patch_reasons(record)
  end

  defp laptop_reasons(reasons, _record), do: reasons

  defp personal_reasons(reasons, %{kind: :personal_device} = record) do
    reasons
    |> add_unless(flag(record, :corporate_data_assumed), :corporate_data_unassumed)
    |> add_unless(flag(record, :policy_answered), :personal_policy_unanswered)
    |> add_unless(flag(record, :managed), :personal_unmanaged)
    |> add_unless(flag(record, :encryption_employed), :personal_unencrypted)
    |> add_unless(flag(record, :remote_wipe_capable), :wipe_unavailable)
    |> add_unless(flag(record, :wipe_default_immediate), :wipe_not_default)
  end

  defp personal_reasons(reasons, _record), do: reasons

  defp smartphone_reasons(reasons, %{kind: :smartphone} = record) do
    reasons
    |> add_unless(flag(record, :corporate_data_assumed), :phone_data_unassumed)
    |> add_unless(flag(record, :unlock_code_required), :unlock_code_absent)
    |> add_unless(flag(record, :encryption_employed), :phone_unencrypted)
    |> add_unless(flag(record, :remote_wipe_capable), :phone_wipe_unavailable)
    |> add_unless(flag(record, :remote_wipe_tested), :phone_wipe_untested)
    |> add_unless(flag(record, :wipe_default_immediate), :phone_wipe_not_default)
    |> add_unless(flag(record, :policy_answered), :phone_policy_unanswered)
  end

  defp smartphone_reasons(reasons, _record), do: reasons

  defp metadata_reasons(reasons, %{kind: :metadata} = record) do
    reasons
    |> add_unless(flag(record, :metadata_inventoried), :metadata_uninventoried)
    |> add_unless(flag(record, :geolocation_stripped), :geolocation_present)
    |> add_unless(flag(record, :identity_stripped), :identity_present)
    |> add_unless(flag(record, :version_stripped), :version_present)
    |> add_unless(flag(record, :release_reviewed), :release_unreviewed)
  end

  defp metadata_reasons(reasons, _record), do: reasons

  defp embedded_reasons(reasons, %{kind: :embedded_device} = record) do
    reasons
    |> add_unless(flag(record, :inventoried), :embedded_uninventoried)
    |> add_if(
      flag(record, :default_credentials) and not flag(record, :credentials_rotated),
      :default_credentials_active
    )
    |> add_unless(flag(record, :management_tooling), :management_tooling_absent)
    |> add_unless(flag(record, :patch_applied), :embedded_unpatched)
    |> add_if(flag(record, :internet_reachable), :embedded_internet_reachable)
    |> add_unless(flag(record, :exposure_inventoried), :exposure_uninventoried)
    |> patch_reasons(record)
  end

  defp embedded_reasons(reasons, _record), do: reasons

  defp industrial_reasons(reasons, %{kind: :industrial_control} = record) do
    reasons
    |> add_unless(flag(record, :inventoried), :control_uninventoried)
    |> add_if(flag(record, :legacy_unpatched), :legacy_system_unpatched)
    |> add_if(
      flag(record, :default_credentials) and not flag(record, :credentials_rotated),
      :control_default_credentials
    )
    |> add_if(
      flag(record, :cleartext_protocol) and not flag(record, :segmented) and
        not flag(record, :encrypted_channel),
      :cleartext_control_unprotected
    )
    |> add_unless(flag(record, :command_authorization), :commands_unauthorized)
    |> add_if(flag(record, :internet_reachable), :control_internet_reachable)
    |> add_unless(flag(record, :isolation_verified), :isolation_unverified)
    |> add_unless(flag(record, :exposure_inventoried), :control_exposure_uninventoried)
  end

  defp industrial_reasons(reasons, _record), do: reasons

  defp detonation_reasons(reasons, %{kind: :malware_detonation} = record) do
    reasons
    |> add_unless(flag(record, :detonation_before_delivery), :detonation_after_delivery)
    |> add_unless(flag(record, :file_types_supported), :detonation_file_types_unsupported)
    |> add_unless(flag(record, :platform_fidelity_reviewed), :detonation_fidelity_unreviewed)
    |> add_unless(flag(record, :verdict_defined), :detonation_verdict_undefined)
    |> add_unless(flag(record, :report_defined), :detonation_report_undefined)
    |> add_unless(
      flag(record, :complementary_controls_defined),
      :detonation_without_complement
    )
  end

  defp detonation_reasons(reasons, _record), do: reasons

  defp allowlisting_reasons(reasons, %{kind: :application_allowlisting} = record) do
    reasons
    |> add_unless(flag(record, :inventory_reviewed), :allowlist_inventory_unreviewed)
    |> add_unless(flag(record, :approved_list_defined), :approved_list_undefined)
    |> add_unless(flag(record, :unknown_execution_blocked), :unknown_execution_allowed)
    |> add_unless(flag(record, :exception_reviewed), :allowlist_exception_unreviewed)
    |> add_unless(flag(record, :execution_scoped), :allowlist_scope_undefined)
    |> add_unless(flag(record, :presence_reported), :presence_unreported)
  end

  defp allowlisting_reasons(reasons, _record), do: reasons

  defp endpoint_protection_reasons(reasons, %{kind: :endpoint_protection} = record) do
    reasons
    |> add_unless(flag(record, :antimalware_deployed), :antimalware_absent)
    |> add_unless(flag(record, :definitions_current), :endpoint_definitions_stale)
    |> add_unless(flag(record, :signature_detection), :signature_detection_absent)
    |> add_unless(flag(record, :heuristic_detection), :heuristic_detection_absent)
    |> add_if(flag(record, :signature_only), :signature_only_protection)
    |> add_unless(flag(record, :host_intrusion_prevention), :host_prevention_absent)
    |> add_unless(
      flag(record, :application_allowlisting_defined),
      :endpoint_allowlisting_absent
    )
    |> add_unless(flag(record, :removable_media_controlled), :removable_media_uncontrolled)
    |> add_unless(flag(record, :data_loss_prevention), :data_loss_unprevented)
    |> add_unless(flag(record, :suite_capability_validated), :suite_capability_unvalidated)
    |> add_unless(flag(record, :dedicated_tradeoff_assessed), :dedicated_tradeoff_unassessed)
  end

  defp endpoint_protection_reasons(reasons, _record), do: reasons

  defp cash_terminal_reasons(reasons, %{kind: :cash_terminal} = record) do
    reasons
    |> add_unless(flag(record, :components_inventoried), :terminal_components_uninventoried)
    |> add_unless(flag(record, :pin_encryption_verified), :pin_encryption_unverified)
    |> add_unless(flag(record, :vault_tamper_monitored), :vault_tamper_unmonitored)
    |> add_unless(flag(record, :housing_access_controlled), :housing_access_uncontrolled)
    |> add_unless(flag(record, :key_control_governed), :terminal_key_control_ungoverned)
    |> add_unless(flag(record, :removable_media_blocked), :removable_media_unblocked)
    |> add_unless(flag(record, :boot_integrity_verified), :boot_integrity_unverified)
    |> add_unless(
      flag(record, :application_allowlisting_defined),
      :terminal_allowlisting_absent
    )
    |> add_unless(flag(record, :unauthorized_software_blocked), :unauthorized_software_allowed)
    |> add_unless(flag(record, :antimalware_deployed), :terminal_antimalware_absent)
    |> add_unless(flag(record, :definitions_current), :terminal_definitions_stale)
    |> add_unless(flag(record, :heuristic_detection), :terminal_heuristics_absent)
    |> add_unless(flag(record, :command_authorization), :dispenser_commands_unauthorized)
    |> add_unless(flag(record, :dispenser_limit_enforced), :dispenser_limit_unenforced)
    |> add_unless(flag(record, :memory_disk_hunting), :resident_code_unhunted)
    |> add_unless(
      flag(record, :operator_authentication_strong),
      :operator_authentication_weak
    )
    |> add_unless(flag(record, :cash_reconciliation_monitored), :cash_reconciliation_unmonitored)
  end

  defp cash_terminal_reasons(reasons, _record), do: reasons

  defp terminal_fleet_reasons(reasons, %{kind: :terminal_fleet_defense} = record) do
    reasons
    |> add_unless(
      flag(record, :dispenser_interface_authenticated),
      :dispenser_interface_unauthenticated
    )
    |> add_unless(
      flag(record, :direct_interface_access_blocked),
      :direct_interface_access_open
    )
    |> add_unless(flag(record, :diagnostic_tooling_governed), :diagnostic_tooling_ungoverned)
    |> add_unless(flag(record, :segmented), :terminal_network_unsegmented)
    |> add_unless(flag(record, :encrypted_channel), :terminal_channel_unencrypted)
    |> add_unless(flag(record, :remote_access_monitored), :remote_access_unmonitored)
    |> add_unless(
      flag(record, :transaction_anomaly_monitored),
      :transaction_anomaly_unmonitored
    )
    |> add_unless(flag(record, :cashout_pattern_hunting), :cashout_pattern_unhunted)
    |> add_unless(flag(record, :fleet_alerting_centralized), :fleet_alerting_decentralized)
    |> add_unless(flag(record, :physical_inspection_scheduled), :physical_inspection_unscheduled)
    |> add_unless(flag(record, :patch_applied), :terminal_patch_stale)
    |> add_unless(flag(record, :incident_response_ready), :incident_response_unready)
  end

  defp terminal_fleet_reasons(reasons, _record), do: reasons

  @deny_reasons [
    :data_not_central,
    :local_storage_excessive,
    :session_not_server_side,
    :variant_patch_unapplied,
    :patch_never_issued_unmitigated,
    :device_unmanaged,
    :beyond_perimeter_unprotected,
    :disk_unencrypted,
    :pivot_open,
    :posture_failure_admitted,
    :personal_unmanaged,
    :personal_unencrypted,
    :wipe_unavailable,
    :unlock_code_absent,
    :phone_unencrypted,
    :phone_wipe_unavailable,
    :geolocation_present,
    :identity_present,
    :default_credentials_active,
    :embedded_internet_reachable,
    :legacy_system_unpatched,
    :control_default_credentials,
    :cleartext_control_unprotected,
    :commands_unauthorized,
    :control_internet_reachable,
    :detonation_after_delivery,
    :unknown_execution_allowed,
    :antimalware_absent,
    :endpoint_definitions_stale,
    :pin_encryption_unverified,
    :housing_access_uncontrolled,
    :removable_media_unblocked,
    :unauthorized_software_allowed,
    :dispenser_commands_unauthorized,
    :dispenser_interface_unauthenticated,
    :direct_interface_access_open,
    :terminal_network_unsegmented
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
