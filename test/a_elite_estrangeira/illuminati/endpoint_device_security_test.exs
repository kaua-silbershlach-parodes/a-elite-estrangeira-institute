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
end
