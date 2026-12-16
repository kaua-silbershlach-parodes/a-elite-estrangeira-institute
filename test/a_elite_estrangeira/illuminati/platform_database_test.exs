defmodule AEliteEstrangeira.Illuminati.PlatformDatabaseTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.PlatformDatabase

  defp evaluate(record) do
    {:ok, %{records: [evaluated]}} = PlatformDatabase.evaluate(%{records: [record]})
    evaluated
  end

  defp os_record do
    %{
      kind: :os_protection,
      layered_components: true,
      adjacent_layer_only: true,
      layer_failure_isolated: true,
      abstraction_hides_internals: true,
      opaque_handles: true,
      process_isolation: true,
      hardware_segmentation: true,
      kernel_ring: 0,
      os_ring: 1,
      drivers_ring: 2,
      applications_ring: 3
    }
  end

  defp platform_record do
    %{
      kind: :platform_trust,
      hardware_key_store: true,
      firmware_authenticated: true,
      measurements_recorded: true,
      attestation_supported: true,
      platform_authentication: true,
      disk_encryption_bound: true,
      keys_protected: true
    }
  end

  defp virtualization_record do
    %{
      kind: :virtualization,
      hypervisor_type: :bare_metal,
      virtualization_mode: :full,
      guests_isolated: true,
      hypervisor_controls_resources: true,
      hypervisor_hardened: true,
      escape_assessed: true,
      guest_count: 4
    }
  end

  defp virtual_security_record do
    %{
      kind: :virtual_security,
      host_patched: true,
      guests_patched: true,
      hypervisor_patched: true,
      network_segmented: true,
      firewall_present: true,
      management_restricted: true,
      escape_monitoring: true,
      device_errors_monitored: true,
      golden_image_patched: true,
      snapshot_restore_tested: true
    }
  end

  defp transaction_record do
    %{
      kind: :transaction,
      lock_timeout_set: true,
      participants: 3,
      votes_yes: 3,
      votes_no: 0,
      commit_requested: true,
      rollback_available: true,
      two_phase_commit: true,
      checkpoint_age_minutes: 5,
      max_checkpoint_age_minutes: 15
    }
  end

  test "complete operating system protection allows" do
    assert %{decision: :allow, reasons: [], score: 100} = evaluate(os_record())
  end

  test "kernel outside inner ring denies" do
    assert %{decision: :deny, reasons: [:kernel_outside_inner_ring]} =
             evaluate(%{os_record() | kernel_ring: 3})
  end

  test "application in privileged ring denies" do
    assert %{decision: :deny, reasons: [:application_in_privileged_ring]} =
             evaluate(%{os_record() | applications_ring: 0})
  end

  test "layer failure propagation holds" do
    assert %{decision: :hold, reasons: [:layer_failure_propagates]} =
             evaluate(%{os_record() | layer_failure_isolated: false})
  end

  test "complete platform trust allows" do
    assert %{decision: :allow, reasons: []} = evaluate(platform_record())
  end

  test "attestation without measurements denies" do
    evaluated = evaluate(%{platform_record() | measurements_recorded: false})
    assert evaluated.decision == :deny
    assert :attestation_without_measurements in evaluated.reasons
  end

  test "unbound disk encryption holds" do
    assert %{decision: :hold, reasons: [:disk_encryption_unbound]} =
             evaluate(%{platform_record() | disk_encryption_bound: false})
  end

  test "bare metal full virtualization allows" do
    assert %{decision: :allow, reasons: []} = evaluate(virtualization_record())
  end

  test "hosted paravirtualization allows with controls" do
    record = %{
      virtualization_record()
      | hypervisor_type: :hosted,
        virtualization_mode: :paravirtual
    }

    assert %{decision: :allow, reasons: []} = evaluate(record)
  end

  test "direct guest hardware access denies" do
    record = Map.put(virtualization_record(), :direct_hardware_access, true)
    assert %{decision: :deny, reasons: [:guest_direct_hardware]} = evaluate(record)
  end

  test "unassessed guest escape holds" do
    assert %{decision: :hold, reasons: [:escape_unassessed]} =
             evaluate(%{virtualization_record() | escape_assessed: false})
  end

  test "complete virtual desktop allows" do
    record = %{
      kind: :virtual_desktop,
      central_image: true,
      image_patched: true,
      remote_access_secure: true,
      central_backup: true,
      central_patching: true,
      session_isolated: true
    }

    assert %{decision: :allow, reasons: []} = evaluate(record)
  end

  test "hosted server with assigned responsibility allows" do
    record = %{
      kind: :hosted_server,
      service_model: :infrastructure,
      patching_responsibility_assigned: true,
      backup_responsibility_assigned: true,
      hypervisor_responsibility_assigned: true,
      guest_control_bounded: true,
      exit_terms_defined: true,
      sizing_bounded: true
    }

    assert %{decision: :allow, reasons: []} = evaluate(record)
  end

  test "unassigned patching responsibility denies hosted server" do
    record = %{
      kind: :hosted_server,
      backup_responsibility_assigned: true,
      hypervisor_responsibility_assigned: true,
      guest_control_bounded: true,
      exit_terms_defined: true,
      sizing_bounded: true
    }

    assert %{decision: :deny, reasons: [:patching_responsibility_unassigned]} = evaluate(record)
  end

  test "legacy offline conversion allows" do
    record = %{
      kind: :conversion,
      conversion_mode: :offline,
      legacy_system: true,
      snapshot_before: true,
      rollback_tested: true,
      clone_network_isolated: true,
      source_backup: true
    }

    assert %{decision: :allow, reasons: []} = evaluate(record)
  end

  test "legacy online conversion denies" do
    record = %{
      kind: :conversion,
      conversion_mode: :online,
      legacy_system: true,
      snapshot_before: true,
      rollback_tested: true,
      clone_network_isolated: true,
      source_backup: true
    }

    assert %{decision: :deny, reasons: [:legacy_online_conversion]} = evaluate(record)
  end

  test "complete virtual security allows" do
    assert %{decision: :allow, reasons: []} = evaluate(virtual_security_record())
  end

  test "unpatched hypervisor denies virtual security" do
    assert %{decision: :deny, reasons: [:hypervisor_unpatched]} =
             evaluate(%{virtual_security_record() | hypervisor_patched: false})
  end

  test "shared clipboard denies virtual security" do
    record = Map.put(virtual_security_record(), :shared_clipboard_enabled, true)
    assert %{decision: :deny, reasons: [:shared_clipboard_enabled]} = evaluate(record)
  end

  test "mixed trust levels deny virtual security" do
    record = Map.put(virtual_security_record(), :mixed_trust_levels, true)
    assert %{decision: :deny, reasons: [:mixed_trust_levels]} = evaluate(record)
  end

  test "hypervisor without firewall holds virtual security" do
    assert %{decision: :hold, reasons: [:firewall_absent]} =
             evaluate(%{virtual_security_record() | firewall_present: false})
  end

  test "schema change with scope and approver allows" do
    record = %{
      kind: :database_system,
      operation: :schema,
      schema_scope: true,
      second_approver: true,
      operations_authorized: true,
      integrity_controls: true,
      external_access_mediated: true
    }

    assert %{decision: :allow, reasons: []} = evaluate(record)
  end

  test "schema change without approver denies" do
    record = %{
      kind: :database_system,
      operation: :schema,
      schema_scope: true,
      operations_authorized: true,
      integrity_controls: true,
      external_access_mediated: true
    }

    assert %{decision: :deny, reasons: [:schema_approver_missing]} = evaluate(record)
  end

  test "complete database integrity allows" do
    record = %{
      kind: :database_integrity,
      semantic_valid: true,
      primary_key_present: true,
      primary_key_unique: true,
      referential_valid: true,
      type_valid: true,
      value_valid: true,
      uniqueness_enforced: true,
      operation_permitted: true
    }

    assert %{decision: :allow, reasons: []} = evaluate(record)
  end

  test "dangling reference denies integrity" do
    record = %{
      kind: :database_integrity,
      semantic_valid: true,
      primary_key_present: true,
      primary_key_unique: true,
      type_valid: true,
      value_valid: true,
      uniqueness_enforced: true,
      operation_permitted: true
    }

    assert %{decision: :deny, reasons: [:reference_dangling]} = evaluate(record)
  end

  test "unanimous transaction commit allows" do
    assert %{decision: :allow, reasons: []} = evaluate(transaction_record())
  end

  test "negative vote denies commit" do
    record = %{transaction_record() | votes_yes: 2, votes_no: 1}
    assert %{decision: :deny, reasons: [:commit_without_unanimity]} = evaluate(record)
  end

  test "stale checkpoint holds transaction" do
    record = %{transaction_record() | checkpoint_age_minutes: 30}
    assert %{decision: :hold, reasons: [:checkpoint_stale]} = evaluate(record)
  end

  test "separate analytics store allows" do
    record = %{
      kind: :analytics_store,
      mining_purpose: :intrusion_detection,
      separate_store: true,
      normalized: true,
      deduplicated: true,
      anomaly_threshold_set: true,
      operational_isolated: true,
      audit_enabled: true
    }

    assert %{decision: :allow, reasons: []} = evaluate(record)
  end

  test "aggregation above clearance denies disclosure" do
    record = %{
      kind: :query_disclosure,
      clearance: 2,
      result_sensitivity: 4,
      inferred_sensitivity: 2,
      aggregation_control: true,
      inference_control: true,
      content_dependent_rules: true,
      query_time_control: true
    }

    assert %{decision: :deny, reasons: [:aggregation_exceeds_clearance]} = evaluate(record)
  end

  test "inference above clearance denies disclosure" do
    record = %{
      kind: :query_disclosure,
      clearance: 2,
      result_sensitivity: 2,
      inferred_sensitivity: 5,
      aggregation_control: true,
      inference_control: true,
      content_dependent_rules: true,
      query_time_control: true
    }

    assert %{decision: :deny, reasons: [:inference_exceeds_clearance]} = evaluate(record)
  end

  test "load sharing replica with two nodes allows" do
    record = %{
      kind: :replica,
      replica_mode: :load_sharing,
      separate_host: true,
      replication_lag_seconds: 2,
      max_replication_lag_seconds: 10,
      failover_tested: true,
      failure_alerting: true,
      active_nodes: 2
    }

    assert %{decision: :allow, reasons: []} = evaluate(record)
  end

  test "single node load sharing denies" do
    record = %{
      kind: :replica,
      replica_mode: :load_sharing,
      separate_host: true,
      replication_lag_seconds: 2,
      max_replication_lag_seconds: 10,
      failover_tested: true,
      failure_alerting: true,
      active_nodes: 1
    }

    assert %{decision: :deny, reasons: [:load_sharing_single_node]} = evaluate(record)
  end

  test "summary counts decisions virtualized attested and database" do
    {:ok, %{summary: summary}} =
      PlatformDatabase.evaluate(%{
        records: [virtualization_record(), platform_record(), transaction_record()]
      })

    assert summary == %{
             total: 3,
             allowed: 3,
             held: 0,
             denied: 0,
             virtualized: 1,
             attested: 1,
             database: 1
           }
  end

  test "invalid requests are rejected" do
    assert {:error, :invalid_request} = PlatformDatabase.evaluate(%{})
    assert {:error, :invalid_request} = PlatformDatabase.evaluate(%{records: []})

    assert {:error, :invalid_request} =
             PlatformDatabase.evaluate(%{records: [%{kind: :unknown}]})

    assert {:error, :invalid_request} =
             PlatformDatabase.evaluate(%{records: [%{os_record() | kernel_ring: 4}]})

    assert {:error, :invalid_request} =
             PlatformDatabase.evaluate(%{records: [%{virtualization_record() | guest_count: -1}]})

    assert {:error, :invalid_request} = PlatformDatabase.evaluate("records")
  end
end
