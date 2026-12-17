defmodule AEliteEstrangeira.Illuminati.EndpointDeviceSecurityTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.EndpointDeviceSecurity

  defp thin(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :thin_client,
        central_applications: true,
        central_data: true,
        central_administration: true,
        central_backup: true,
        local_storage_minimal: true,
        local_execution_minimal: true,
        server_side_session: true,
        hardened_system: true,
        patch_applied: true
      },
      overrides
    )
  end

  defp mobile(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :mobile_management,
        inventoried: true,
        managed: true,
        platform_supports_class: true,
        beyond_perimeter: true,
        host_security: true,
        policy_answered: true
      },
      overrides
    )
  end

  defp laptop(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :laptop,
        host_security: true,
        full_disk_encryption: true,
        patch_applied: true,
        definitions_current: true,
        web_filtering: true,
        pivot_blocked: true,
        tunnel_inspected: true,
        posture_checked: true,
        posture_quarantine: true,
        indicators_checked: true
      },
      overrides
    )
  end

  defp personal(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :personal_device,
        ownership: :personal,
        corporate_data_assumed: true,
        policy_answered: true,
        managed: true,
        encryption_employed: true,
        remote_wipe_capable: true,
        wipe_default_immediate: true
      },
      overrides
    )
  end

  defp phone(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :smartphone,
        ownership: :personal,
        corporate_data_assumed: true,
        unlock_code_required: true,
        encryption_employed: true,
        remote_wipe_capable: true,
        remote_wipe_tested: true,
        wipe_default_immediate: true,
        policy_answered: true
      },
      overrides
    )
  end

  defp metadata(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :metadata,
        metadata_inventoried: true,
        geolocation_stripped: true,
        identity_stripped: true,
        version_stripped: true,
        release_reviewed: true
      },
      overrides
    )
  end

  defp embedded(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :embedded_device,
        inventoried: true,
        default_credentials: true,
        credentials_rotated: true,
        management_tooling: true,
        patch_applied: true,
        exposure_inventoried: true
      },
      overrides
    )
  end

  defp control(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :industrial_control,
        inventoried: true,
        default_credentials: true,
        credentials_rotated: true,
        cleartext_protocol: true,
        segmented: true,
        command_authorization: true,
        isolation_verified: true,
        exposure_inventoried: true
      },
      overrides
    )
  end

  defp evaluate(records), do: EndpointDeviceSecurity.evaluate(%{records: records})

  test "central thin client is allowed" do
    assert {:ok, %{records: [%{decision: :allow, score: 100}]}} = evaluate([thin()])
  end

  test "local data on thin client is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([thin(%{central_data: false, local_storage_minimal: false})])

    assert :data_not_central in reasons
    assert :local_storage_excessive in reasons
  end

  test "vendor variant patch lag beyond bound is held" do
    assert {:ok, %{records: [%{decision: :hold, reasons: [:vendor_patch_lag_excessive]}]}} =
             evaluate([thin(%{patch_source: :vendor_variant, patch_lag_days: 76})])
  end

  test "unapplied variant patch without compensation is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([thin(%{patch_source: :vendor_variant, patch_applied: false})])

    assert :variant_patch_unapplied in reasons
  end

  test "compensating control covers never issued patch" do
    assert {:ok, %{records: [%{decision: :allow}]}} =
             evaluate([
               thin(%{
                 patch_source: :vendor_variant,
                 patch_applied: false,
                 patch_never_issued: true,
                 compensating_control: true
               })
             ])
  end

  test "managed mobile device beyond perimeter is allowed" do
    assert {:ok, %{records: [%{decision: :allow}]}} = evaluate([mobile()])
  end

  test "unmanaged mobile device is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([mobile(%{managed: false})])

    assert :device_unmanaged in reasons
  end

  test "unsupported platform class is held" do
    assert {:ok, %{records: [%{decision: :hold, reasons: [:platform_class_unsupported]}]}} =
             evaluate([mobile(%{platform_supports_class: false})])
  end

  test "protected laptop is allowed" do
    assert {:ok, %{records: [%{decision: :allow, score: 100}]}} = evaluate([laptop()])
  end

  test "unencrypted laptop disk is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([laptop(%{full_disk_encryption: false})])

    assert :disk_unencrypted in reasons
  end

  test "open pivot from laptop is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([laptop(%{pivot_blocked: false, tunnel_inspected: false})])

    assert :pivot_open in reasons
    assert :tunnel_uninspected in reasons
  end

  test "admitting posture failure is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([laptop(%{posture_quarantine: false})])

    assert :posture_failure_admitted in reasons
  end

  test "managed personal device is allowed" do
    assert {:ok, %{records: [%{decision: :allow, ownership: :personal}]}} =
             evaluate([personal()])
  end

  test "personal device without wipe is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([personal(%{remote_wipe_capable: false})])

    assert :wipe_unavailable in reasons
  end

  test "protected smartphone is allowed" do
    assert {:ok, %{records: [%{decision: :allow}]}} = evaluate([phone()])
  end

  test "smartphone without unlock code is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([phone(%{unlock_code_required: false})])

    assert :unlock_code_absent in reasons
  end

  test "untested phone wipe is held" do
    assert {:ok, %{records: [%{decision: :hold, reasons: [:phone_wipe_untested]}]}} =
             evaluate([phone(%{remote_wipe_tested: false})])
  end

  test "stripped metadata is allowed" do
    assert {:ok, %{records: [%{decision: :allow}]}} = evaluate([metadata()])
  end

  test "geolocation metadata is denied publication" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([metadata(%{geolocation_stripped: false, identity_stripped: false})])

    assert :geolocation_present in reasons
    assert :identity_present in reasons
  end

  test "rotated embedded device is allowed" do
    assert {:ok, %{records: [%{decision: :allow}]}} = evaluate([embedded()])
  end

  test "default credentials on embedded device are denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([embedded(%{credentials_rotated: false})])

    assert :default_credentials_active in reasons
  end

  test "internet reachable embedded device is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([embedded(%{internet_reachable: true})])

    assert :embedded_internet_reachable in reasons
  end

  test "segmented industrial control is allowed" do
    assert {:ok, %{records: [%{decision: :allow}]}} = evaluate([control()])
  end

  test "cleartext unsegmented control is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([control(%{segmented: false})])

    assert :cleartext_control_unprotected in reasons
  end

  test "internet reachable control device is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([control(%{internet_reachable: true, legacy_unpatched: true})])

    assert :control_internet_reachable in reasons
    assert :legacy_system_unpatched in reasons
  end

  test "summary counts decisions ownership and patch source" do
    assert {:ok, %{summary: summary}} =
             evaluate([
               thin(%{patch_source: :vendor_variant}),
               personal(),
               phone(%{unlock_code_required: false})
             ])

    assert summary == %{
             total: 3,
             allowed: 2,
             held: 0,
             denied: 1,
             personal: 2,
             vendor_variant: 1
           }
  end

  test "invalid requests are rejected" do
    assert {:error, :invalid_request} = EndpointDeviceSecurity.evaluate(%{})
    assert {:error, :invalid_request} = evaluate([])
    assert {:error, :invalid_request} = evaluate([%{kind: :unknown}])
    assert {:error, :invalid_request} = evaluate([thin(%{patch_lag_days: -1})])
    assert {:error, :invalid_request} = evaluate([thin(%{managed: "yes"})])
    assert {:error, :invalid_request} = EndpointDeviceSecurity.evaluate("records")
  end

  test "detonation allowlisting and endpoint protection allow" do
    assert {:ok, %{records: records}} =
             evaluate([
               %{
                 kind: :malware_detonation,
                 detonation_before_delivery: true,
                 file_types_supported: true,
                 platform_fidelity_reviewed: true,
                 verdict_defined: true,
                 report_defined: true,
                 complementary_controls_defined: true
               },
               %{
                 kind: :application_allowlisting,
                 inventory_reviewed: true,
                 approved_list_defined: true,
                 unknown_execution_blocked: true,
                 exception_reviewed: true,
                 execution_scoped: true,
                 presence_reported: true
               },
               %{
                 kind: :endpoint_protection,
                 antimalware_deployed: true,
                 definitions_current: true,
                 signature_detection: true,
                 heuristic_detection: true,
                 host_intrusion_prevention: true,
                 application_allowlisting_defined: true,
                 removable_media_controlled: true,
                 data_loss_prevention: true,
                 suite_capability_validated: true,
                 dedicated_tradeoff_assessed: true
               }
             ])

    assert Enum.all?(records, &(&1.decision == :allow))
  end

  test "late detonation unknown execution and absent antimalware deny" do
    assert {:ok, %{records: [%{decision: :deny, reasons: detonation_reasons}]}} =
             evaluate([%{kind: :malware_detonation}])

    assert :detonation_after_delivery in detonation_reasons
    assert :detonation_fidelity_unreviewed in detonation_reasons

    assert {:ok, %{records: [%{decision: :deny, reasons: allowlist_reasons}]}} =
             evaluate([%{kind: :application_allowlisting, approved_list_defined: true}])

    assert :unknown_execution_allowed in allowlist_reasons
    assert :allowlist_exception_unreviewed in allowlist_reasons

    assert {:ok, %{records: [%{decision: :deny, reasons: protection_reasons}]}} =
             evaluate([%{kind: :endpoint_protection}])

    assert :antimalware_absent in protection_reasons
    assert :endpoint_definitions_stale in protection_reasons
  end

  test "signature only suite without validation is held" do
    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             evaluate([
               %{
                 kind: :endpoint_protection,
                 antimalware_deployed: true,
                 definitions_current: true,
                 signature_detection: true,
                 signature_only: true
               }
             ])

    assert :signature_only_protection in reasons
    assert :heuristic_detection_absent in reasons
    assert :suite_capability_unvalidated in reasons
    assert :dedicated_tradeoff_unassessed in reasons
  end

  defp cash_terminal(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :cash_terminal,
        components_inventoried: true,
        pin_encryption_verified: true,
        vault_tamper_monitored: true,
        housing_access_controlled: true,
        key_control_governed: true,
        removable_media_blocked: true,
        boot_integrity_verified: true,
        application_allowlisting_defined: true,
        unauthorized_software_blocked: true,
        antimalware_deployed: true,
        definitions_current: true,
        heuristic_detection: true,
        command_authorization: true,
        dispenser_limit_enforced: true,
        memory_disk_hunting: true,
        operator_authentication_strong: true,
        cash_reconciliation_monitored: true
      },
      overrides
    )
  end

  test "governed cash terminal is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             evaluate([cash_terminal()])
  end

  test "uncontrolled housing and removable media deny cash terminal" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([
               cash_terminal(%{
                 housing_access_controlled: false,
                 removable_media_blocked: false,
                 command_authorization: false
               })
             ])

    assert :housing_access_uncontrolled in reasons
    assert :removable_media_unblocked in reasons
    assert :dispenser_commands_unauthorized in reasons
  end

  test "unhunted resident code holds cash terminal" do
    assert {:ok, %{records: [%{decision: :hold, reasons: [:resident_code_unhunted]}]}} =
             evaluate([cash_terminal(%{memory_disk_hunting: false})])
  end

  defp terminal_fleet(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :terminal_fleet_defense,
        dispenser_interface_authenticated: true,
        direct_interface_access_blocked: true,
        diagnostic_tooling_governed: true,
        segmented: true,
        encrypted_channel: true,
        remote_access_monitored: true,
        transaction_anomaly_monitored: true,
        cashout_pattern_hunting: true,
        fleet_alerting_centralized: true,
        physical_inspection_scheduled: true,
        patch_applied: true,
        incident_response_ready: true
      },
      overrides
    )
  end

  test "defended terminal fleet is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: []}]}} =
             evaluate([terminal_fleet()])
  end

  test "open direct dispenser interface denies terminal fleet" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             evaluate([
               terminal_fleet(%{
                 direct_interface_access_blocked: false,
                 dispenser_interface_authenticated: false,
                 segmented: false
               })
             ])

    assert :direct_interface_access_open in reasons
    assert :dispenser_interface_unauthenticated in reasons
    assert :terminal_network_unsegmented in reasons
  end

  test "unhunted cashout pattern holds terminal fleet" do
    assert {:ok, %{records: [%{decision: :hold, reasons: [:cashout_pattern_unhunted]}]}} =
             evaluate([terminal_fleet(%{cashout_pattern_hunting: false})])
  end
end
