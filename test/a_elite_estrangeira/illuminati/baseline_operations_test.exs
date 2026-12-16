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
        drift_monitored: true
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
end
