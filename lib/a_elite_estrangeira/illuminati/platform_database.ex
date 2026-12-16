defmodule AEliteEstrangeira.Illuminati.PlatformDatabase do
  @moduledoc """
  Deterministic platform protection, virtualization and
  database security decision.

  Operating system protection layers components so each one
  reaches only adjacent layers, a layer failure stays
  contained, abstraction hides kernel internals behind
  opaque handles, processes stay isolated and hardware
  segmentation bounds reach. Ring placement puts the kernel
  innermost, then operating system components, drivers and
  utilities, and applications outermost, with a reference
  monitor enforcing access to ring objects. A hardware
  trust anchor stores keys and certificates, authenticates
  firmware integrity, records platform measurements and
  supports authentication, attestation and hardware bound
  disk encryption. Presence of the anchor alone never
  allows: attestation without measurements denies.

  A hypervisor on a host mediates every guest access to
  virtualized processor, disk, memory and devices. Guests
  never reach hardware directly and stay isolated from
  each other, because the hypervisor is the critical trust
  boundary and guest escape reaches host and guests alike.
  Bare metal and hosted hypervisors, full and
  paravirtualization, centralized virtual desktops and
  hosted virtual servers all carry the same rule: host and
  guests are patched and hardened, networks stay
  segmented, mixed trust levels never share a host, shared
  clipboard and drag and drop channels stay disabled, the
  management interface stays restricted, hypervisor logs
  and virtual device errors stay monitored, and a
  hypervisor never replaces a firewall. Conversion from
  physical to virtual keeps a snapshot and a tested
  rollback, legacy systems convert offline, and clones
  stay on isolated networks from patched golden images.
  Hosted service responsibility for patching, backup and
  the hypervisor is assigned by name, never assumed.

  Database systems separate schema definition from data
  examination and manipulation: schema change needs its
  own scope and a second approver, data access needs
  granted read or write scope without excess, and external
  access stays mediated. Semantic integrity keeps types,
  logical values, uniqueness and permitted operations
  valid; entity integrity keeps the primary key present
  and unique; referential integrity keeps every reference
  pointing at an existing key. Transactions lock without
  deadlock, bound lock waiting, commit only when every
  distributed participant votes yes, keep rollback ready
  and recover from a recent checkpoint. Analytical stores
  stay separate from operational stores, normalize and
  deduplicate heterogeneous inputs, and mine patterns only
  for intrusion detection, fraud detection or database
  audit. Aggregation and inference are controlled during
  query processing with content dependent rules, because
  individually authorized items can collectively reveal
  what clearance forbids. Fault tolerance keeps a shadow
  replica on a separate host with bounded replication lag,
  tested fail over, failure alerting and, for load
  sharing, at least two active nodes. Counts stay
  integers.
  """

  @kinds [
    :os_protection,
    :platform_trust,
    :virtualization,
    :virtual_desktop,
    :hosted_server,
    :conversion,
    :virtual_security,
    :database_system,
    :database_integrity,
    :transaction,
    :analytics_store,
    :query_disclosure,
    :replica
  ]
  @hypervisor_types [:bare_metal, :hosted, :os_level, :none]
  @virtualization_modes [:full, :paravirtual, :os_level]
  @service_models [:infrastructure, :platform, :software, :desktop, :server]
  @conversion_modes [:online, :offline]
  @operations [:schema, :data_read, :data_write]
  @mining_purposes [:intrusion_detection, :fraud_detection, :database_audit, :other]
  @replica_modes [:standby, :load_sharing]
  @boolean_fields [
    :layered_components,
    :adjacent_layer_only,
    :layer_failure_isolated,
    :abstraction_hides_internals,
    :opaque_handles,
    :process_isolation,
    :hardware_segmentation,
    :hardware_key_store,
    :firmware_authenticated,
    :measurements_recorded,
    :attestation_supported,
    :platform_authentication,
    :disk_encryption_bound,
    :keys_protected,
    :guests_isolated,
    :direct_hardware_access,
    :hypervisor_controls_resources,
    :hypervisor_hardened,
    :escape_assessed,
    :central_image,
    :image_patched,
    :remote_access_secure,
    :central_backup,
    :central_patching,
    :session_isolated,
    :patching_responsibility_assigned,
    :backup_responsibility_assigned,
    :hypervisor_responsibility_assigned,
    :guest_control_bounded,
    :exit_terms_defined,
    :sizing_bounded,
    :legacy_system,
    :snapshot_before,
    :rollback_tested,
    :clone_network_isolated,
    :source_backup,
    :host_patched,
    :guests_patched,
    :hypervisor_patched,
    :network_segmented,
    :firewall_present,
    :shared_clipboard_enabled,
    :drag_drop_enabled,
    :mixed_trust_levels,
    :management_restricted,
    :escape_monitoring,
    :device_errors_monitored,
    :golden_image_patched,
    :snapshot_restore_tested,
    :schema_scope,
    :second_approver,
    :data_scope_granted,
    :excess_scope,
    :operations_authorized,
    :integrity_controls,
    :external_access_mediated,
    :semantic_valid,
    :primary_key_present,
    :primary_key_unique,
    :referential_valid,
    :type_valid,
    :value_valid,
    :uniqueness_enforced,
    :operation_permitted,
    :lock_conflict,
    :deadlock_detected,
    :lock_timeout_set,
    :commit_requested,
    :rollback_available,
    :two_phase_commit,
    :separate_store,
    :normalized,
    :deduplicated,
    :anomaly_threshold_set,
    :operational_isolated,
    :audit_enabled,
    :aggregation_control,
    :inference_control,
    :content_dependent_rules,
    :query_time_control,
    :separate_host,
    :failover_tested,
    :failure_alerting,
    :standby_ready
  ]
  @count_fields [
    :guest_count,
    :participants,
    :votes_yes,
    :votes_no,
    :checkpoint_age_minutes,
    :max_checkpoint_age_minutes,
    :small_cell_count,
    :replication_lag_seconds,
    :max_replication_lag_seconds,
    :active_nodes
  ]
  @max_records 64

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
           virtualized:
             Enum.count(
               evaluated,
               &(&1.kind in [:virtualization, :virtual_desktop, :hosted_server, :virtual_security] and
                   &1.decision == :allow)
             ),
           attested:
             Enum.count(evaluated, &(&1.kind == :platform_trust and &1.decision == :allow)),
           database:
             Enum.count(
               evaluated,
               &(&1.kind in [
                   :database_system,
                   :database_integrity,
                   :transaction,
                   :analytics_store,
                   :query_disclosure,
                   :replica
                 ])
             )
         }
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  defp valid_record?(%{} = record) do
    Map.get(record, :kind) in @kinds and
      Map.get(record, :hypervisor_type, :bare_metal) in @hypervisor_types and
      Map.get(record, :virtualization_mode, :full) in @virtualization_modes and
      Map.get(record, :service_model, :server) in @service_models and
      Map.get(record, :conversion_mode, :offline) in @conversion_modes and
      Map.get(record, :operation, :data_read) in @operations and
      Map.get(record, :mining_purpose, :database_audit) in @mining_purposes and
      Map.get(record, :replica_mode, :standby) in @replica_modes and
      level?(Map.get(record, :kernel_ring, 0), 3) and
      level?(Map.get(record, :os_ring, 1), 3) and
      level?(Map.get(record, :drivers_ring, 2), 3) and
      level?(Map.get(record, :applications_ring, 3), 3) and
      level?(Map.get(record, :clearance, 0), 5) and
      level?(Map.get(record, :result_sensitivity, 0), 5) and
      level?(Map.get(record, :inferred_sensitivity, 0), 5) and
      Enum.all?(@count_fields, fn field -> level?(Map.get(record, field, 0), 1_000_000) end) and
      Enum.all?(@boolean_fields, fn field -> is_boolean(Map.get(record, field, false)) end)
  end

  defp valid_record?(_record), do: false
  defp level?(value, max), do: is_integer(value) and value >= 0 and value <= max
  defp flag(record, field), do: Map.get(record, field, false)
  defp count(record, field), do: Map.get(record, field, 0)

  defp evaluate_record(record) do
    reasons =
      []
      |> os_reasons(record)
      |> platform_reasons(record)
      |> virtualization_reasons(record)
      |> desktop_reasons(record)
      |> hosted_reasons(record)
      |> conversion_reasons(record)
      |> virtual_security_reasons(record)
      |> database_reasons(record)
      |> integrity_reasons(record)
      |> transaction_reasons(record)
      |> analytics_reasons(record)
      |> disclosure_reasons(record)
      |> replica_reasons(record)

    %{
      kind: record.kind,
      decision: decide(reasons),
      reasons: reasons,
      score: max(0, 100 - 10 * length(reasons))
    }
  end

  defp os_reasons(reasons, %{kind: :os_protection} = record) do
    reasons
    |> add_unless(flag(record, :layered_components), :components_unlayered)
    |> add_unless(flag(record, :adjacent_layer_only), :nonadjacent_layer_access)
    |> add_unless(flag(record, :layer_failure_isolated), :layer_failure_propagates)
    |> add_unless(flag(record, :abstraction_hides_internals), :internals_exposed)
    |> add_unless(flag(record, :opaque_handles), :handles_not_opaque)
    |> add_unless(flag(record, :process_isolation), :process_not_isolated)
    |> add_unless(flag(record, :hardware_segmentation), :segmentation_absent)
    |> add_if(count(record, :kernel_ring) != 0, :kernel_outside_inner_ring)
    |> add_if(Map.get(record, :os_ring, 1) != 1, :os_components_misplaced)
    |> add_if(Map.get(record, :drivers_ring, 2) != 2, :drivers_misplaced)
    |> add_if(Map.get(record, :applications_ring, 3) < 3, :application_in_privileged_ring)
  end

  defp os_reasons(reasons, _record), do: reasons

  defp platform_reasons(reasons, %{kind: :platform_trust} = record) do
    reasons
    |> add_unless(flag(record, :hardware_key_store), :hardware_anchor_absent)
    |> add_unless(flag(record, :firmware_authenticated), :firmware_unauthenticated)
    |> add_unless(flag(record, :measurements_recorded), :measurements_unrecorded)
    |> add_if(
      flag(record, :attestation_supported) and not flag(record, :measurements_recorded),
      :attestation_without_measurements
    )
    |> add_unless(flag(record, :attestation_supported), :attestation_unsupported)
    |> add_unless(flag(record, :platform_authentication), :platform_unauthenticated)
    |> add_unless(flag(record, :disk_encryption_bound), :disk_encryption_unbound)
    |> add_unless(flag(record, :keys_protected), :keys_unprotected)
  end

  defp platform_reasons(reasons, _record), do: reasons

  defp virtualization_reasons(reasons, %{kind: :virtualization} = record) do
    reasons
    |> add_if(Map.get(record, :hypervisor_type, :bare_metal) == :none, :hypervisor_absent)
    |> add_unless(flag(record, :guests_isolated), :guests_not_isolated)
    |> add_if(flag(record, :direct_hardware_access), :guest_direct_hardware)
    |> add_unless(flag(record, :hypervisor_controls_resources), :resources_unmediated)
    |> add_unless(flag(record, :hypervisor_hardened), :hypervisor_unhardened)
    |> add_unless(flag(record, :escape_assessed), :escape_unassessed)
    |> add_if(count(record, :guest_count) == 0, :guest_count_empty)
  end

  defp virtualization_reasons(reasons, _record), do: reasons

  defp desktop_reasons(reasons, %{kind: :virtual_desktop} = record) do
    reasons
    |> add_unless(flag(record, :central_image), :image_not_central)
    |> add_unless(flag(record, :image_patched), :image_unpatched)
    |> add_unless(flag(record, :remote_access_secure), :remote_access_insecure)
    |> add_unless(flag(record, :central_backup), :backup_not_central)
    |> add_unless(flag(record, :central_patching), :patching_not_central)
    |> add_unless(flag(record, :session_isolated), :session_not_isolated)
  end

  defp desktop_reasons(reasons, _record), do: reasons

  defp hosted_reasons(reasons, %{kind: :hosted_server} = record) do
    reasons
    |> add_unless(
      flag(record, :patching_responsibility_assigned),
      :patching_responsibility_unassigned
    )
    |> add_unless(
      flag(record, :backup_responsibility_assigned),
      :backup_responsibility_unassigned
    )
    |> add_unless(
      flag(record, :hypervisor_responsibility_assigned),
      :hypervisor_responsibility_unassigned
    )
    |> add_unless(flag(record, :guest_control_bounded), :guest_control_unbounded)
    |> add_unless(flag(record, :exit_terms_defined), :exit_terms_undefined)
    |> add_unless(flag(record, :sizing_bounded), :sizing_unbounded)
  end

  defp hosted_reasons(reasons, _record), do: reasons

  defp conversion_reasons(reasons, %{kind: :conversion} = record) do
    reasons
    |> add_if(
      flag(record, :legacy_system) and Map.get(record, :conversion_mode, :offline) == :online,
      :legacy_online_conversion
    )
    |> add_unless(flag(record, :snapshot_before), :snapshot_missing)
    |> add_unless(flag(record, :rollback_tested), :rollback_untested)
    |> add_unless(flag(record, :clone_network_isolated), :clone_network_exposed)
    |> add_unless(flag(record, :source_backup), :source_backup_missing)
  end

  defp conversion_reasons(reasons, _record), do: reasons

  defp virtual_security_reasons(reasons, %{kind: :virtual_security} = record) do
    reasons
    |> add_unless(flag(record, :host_patched), :host_unpatched)
    |> add_unless(flag(record, :guests_patched), :guests_unpatched)
    |> add_unless(flag(record, :hypervisor_patched), :hypervisor_unpatched)
    |> add_unless(flag(record, :network_segmented), :network_unsegmented)
    |> add_unless(flag(record, :firewall_present), :firewall_absent)
    |> add_if(flag(record, :shared_clipboard_enabled), :shared_clipboard_enabled)
    |> add_if(flag(record, :drag_drop_enabled), :drag_drop_enabled)
    |> add_if(flag(record, :mixed_trust_levels), :mixed_trust_levels)
    |> add_unless(flag(record, :management_restricted), :management_unrestricted)
    |> add_unless(flag(record, :escape_monitoring), :escape_unmonitored)
    |> add_unless(flag(record, :device_errors_monitored), :device_errors_unmonitored)
    |> add_unless(flag(record, :golden_image_patched), :golden_image_unpatched)
    |> add_unless(flag(record, :snapshot_restore_tested), :snapshot_restore_untested)
  end

  defp virtual_security_reasons(reasons, _record), do: reasons

  defp database_reasons(reasons, %{kind: :database_system} = record) do
    schema = Map.get(record, :operation, :data_read) == :schema

    reasons
    |> add_if(schema and not flag(record, :schema_scope), :schema_scope_missing)
    |> add_if(schema and not flag(record, :second_approver), :schema_approver_missing)
    |> add_if(not schema and not flag(record, :data_scope_granted), :data_scope_missing)
    |> add_if(flag(record, :excess_scope), :excess_scope)
    |> add_unless(flag(record, :operations_authorized), :operations_unauthorized)
    |> add_unless(flag(record, :integrity_controls), :integrity_controls_absent)
    |> add_unless(flag(record, :external_access_mediated), :external_access_unmediated)
  end

  defp database_reasons(reasons, _record), do: reasons

  defp integrity_reasons(reasons, %{kind: :database_integrity} = record) do
    reasons
    |> add_unless(flag(record, :semantic_valid), :semantic_invalid)
    |> add_unless(flag(record, :primary_key_present), :primary_key_missing)
    |> add_unless(flag(record, :primary_key_unique), :primary_key_duplicate)
    |> add_unless(flag(record, :referential_valid), :reference_dangling)
    |> add_unless(flag(record, :type_valid), :type_invalid)
    |> add_unless(flag(record, :value_valid), :value_invalid)
    |> add_unless(flag(record, :uniqueness_enforced), :uniqueness_unenforced)
    |> add_unless(flag(record, :operation_permitted), :operation_not_permitted)
  end

  defp integrity_reasons(reasons, _record), do: reasons

  defp transaction_reasons(reasons, %{kind: :transaction} = record) do
    participants = count(record, :participants)

    reasons
    |> add_if(flag(record, :lock_conflict), :lock_conflict)
    |> add_if(flag(record, :deadlock_detected), :deadlock_detected)
    |> add_unless(flag(record, :lock_timeout_set), :lock_timeout_missing)
    |> add_if(participants == 0, :participants_empty)
    |> add_if(
      flag(record, :commit_requested) and
        (count(record, :votes_yes) < participants or count(record, :votes_no) > 0),
      :commit_without_unanimity
    )
    |> add_unless(flag(record, :rollback_available), :rollback_unavailable)
    |> add_unless(flag(record, :two_phase_commit), :two_phase_missing)
    |> add_if(
      count(record, :checkpoint_age_minutes) > count(record, :max_checkpoint_age_minutes),
      :checkpoint_stale
    )
  end

  defp transaction_reasons(reasons, _record), do: reasons

  defp analytics_reasons(reasons, %{kind: :analytics_store} = record) do
    reasons
    |> add_unless(flag(record, :separate_store), :store_not_separate)
    |> add_unless(flag(record, :normalized), :data_unnormalized)
    |> add_unless(flag(record, :deduplicated), :data_duplicated)
    |> add_if(
      Map.get(record, :mining_purpose, :database_audit) == :other,
      :mining_purpose_unapproved
    )
    |> add_unless(flag(record, :anomaly_threshold_set), :anomaly_threshold_missing)
    |> add_unless(flag(record, :operational_isolated), :operational_not_isolated)
    |> add_unless(flag(record, :audit_enabled), :audit_disabled)
  end

  defp analytics_reasons(reasons, _record), do: reasons

  defp disclosure_reasons(reasons, %{kind: :query_disclosure} = record) do
    clearance = count(record, :clearance)

    reasons
    |> add_if(count(record, :result_sensitivity) > clearance, :aggregation_exceeds_clearance)
    |> add_if(count(record, :inferred_sensitivity) > clearance, :inference_exceeds_clearance)
    |> add_if(count(record, :small_cell_count) > 0, :small_cells_present)
    |> add_unless(flag(record, :aggregation_control), :aggregation_uncontrolled)
    |> add_unless(flag(record, :inference_control), :inference_uncontrolled)
    |> add_unless(flag(record, :content_dependent_rules), :content_rules_absent)
    |> add_unless(flag(record, :query_time_control), :query_control_absent)
  end

  defp disclosure_reasons(reasons, _record), do: reasons

  defp replica_reasons(reasons, %{kind: :replica} = record) do
    load_sharing = Map.get(record, :replica_mode, :standby) == :load_sharing

    reasons
    |> add_unless(flag(record, :separate_host), :replica_same_host)
    |> add_if(
      count(record, :replication_lag_seconds) > count(record, :max_replication_lag_seconds),
      :replication_lag_excessive
    )
    |> add_unless(flag(record, :failover_tested), :failover_untested)
    |> add_unless(flag(record, :failure_alerting), :failure_unalerted)
    |> add_if(load_sharing and count(record, :active_nodes) < 2, :load_sharing_single_node)
    |> add_if(not load_sharing and not flag(record, :standby_ready), :standby_not_ready)
  end

  defp replica_reasons(reasons, _record), do: reasons

  @deny_reasons [
    :process_not_isolated,
    :kernel_outside_inner_ring,
    :application_in_privileged_ring,
    :firmware_unauthenticated,
    :attestation_without_measurements,
    :hypervisor_absent,
    :guests_not_isolated,
    :guest_direct_hardware,
    :session_not_isolated,
    :patching_responsibility_unassigned,
    :backup_responsibility_unassigned,
    :legacy_online_conversion,
    :hypervisor_unpatched,
    :shared_clipboard_enabled,
    :drag_drop_enabled,
    :mixed_trust_levels,
    :schema_scope_missing,
    :schema_approver_missing,
    :data_scope_missing,
    :excess_scope,
    :external_access_unmediated,
    :primary_key_missing,
    :primary_key_duplicate,
    :reference_dangling,
    :deadlock_detected,
    :commit_without_unanimity,
    :store_not_separate,
    :aggregation_exceeds_clearance,
    :inference_exceeds_clearance,
    :replica_same_host,
    :load_sharing_single_node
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
