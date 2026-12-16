defmodule AEliteEstrangeira.Illuminati.DataLifecycle do
  @moduledoc """
  Deterministic data ownership, retention and sanitization
  decision.

  The data owner is management, assigns classification,
  ensures controls, reviews access, approves access and
  names a deputy; authority can be delegated while final
  accountability stays with the owner. The system owner
  owns the system, its security plan, design, updates and
  training, coordinating with the data owner and updating
  the plan on significant change. Custodians execute the
  hands-on work the owner directs, such as tested backups,
  restoration, patching and endpoint maintenance, and do
  not make the critical decisions. Users work within
  granted access, policy and acceptable use, label data,
  protect credentials, lock workstations and report
  incidents.

  Sensitive collection stays at the minimum a service
  requires, by lawful and fair means, with defined roles
  and data relevant, accurate, complete and current for
  its purpose. A controller remains accountable when a
  processor handles data under written instructions with
  security terms. Retention fixes how long each type is
  kept and how it is destroyed, applied consistently to
  central stores and local archives, with legal hold
  stopping destruction. Reused media can retain remnants,
  so clearing, purging or destruction matches the media,
  its classification and its destination, and copies are
  inventoried. Volatile memory loses data without power
  and can degrade slowly enough to expose keys, while
  non-volatile and write-once storage persist; sequential
  media is read in order and random access jumps directly.
  Identifiers are hashed only and counts stay integers.
  """

  @kinds [
    :data_owner,
    :system_owner,
    :custodian,
    :user,
    :collection,
    :processing,
    :retention,
    :reuse,
    :storage
  ]
  @media [:paper, :magnetic, :optical, :flash, :hard_drive, :tape, :memory]
  @sanitization [:none, :clearing, :purging, :destruction]
  @destinations [:internal_same_class, :internal_lower_class, :external]
  @storage_classes [:register, :sram, :dram, :secondary, :worm, :sequential, :firmware]
  @access_patterns [:random, :sequential]
  @volatile [:register, :sram, :dram]
  @boolean_fields [
    :management_role,
    :classification_assigned,
    :controls_ensured,
    :access_approver,
    :deputy_named,
    :accountability_retained,
    :security_plan,
    :plan_maintained,
    :training_ensured,
    :update_on_change,
    :controls_assessed,
    :custodian_delegated,
    :data_owner_coordinated,
    :owner_directed,
    :backups_tested,
    :restore_tested,
    :patching_current,
    :endpoint_maintained,
    :classification_administered,
    :decision_authority,
    :access_granted,
    :policy_adhered,
    :acceptable_use,
    :labels_used,
    :strong_password,
    :workstation_locked,
    :trained,
    :incident_reporting,
    :credential_sharing,
    :company_use_only,
    :sensitive,
    :minimum_necessary,
    :lawful_fair,
    :subject_knowledge,
    :purpose_defined,
    :quality_current,
    :roles_defined,
    :external_processor,
    :controller_accountable,
    :written_contract,
    :instructions_only,
    :security_terms,
    :processor_security_verified,
    :destruction_defined,
    :consistent_policy,
    :legal_hold,
    :destruction_scheduled,
    :central_stores_covered,
    :local_archives_covered,
    :purge_after_expiry,
    :classification_known,
    :remanence_assessed,
    :copies_inventoried,
    :sanitization_verified,
    :volatility_known,
    :power_loss_plan,
    :cold_boot_considered,
    :expects_persistence,
    :keys_in_memory,
    :zeroize_on_lock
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
      Map.get(record, :media, :hard_drive) in @media and
      Map.get(record, :sanitization, :none) in @sanitization and
      Map.get(record, :destination, :internal_same_class) in @destinations and
      Map.get(record, :storage_class, :secondary) in @storage_classes and
      Map.get(record, :access_pattern, :random) in @access_patterns and
      Enum.all?(@boolean_fields, fn field -> is_boolean(Map.get(record, field, false)) end) and
      valid_days?(Map.get(record, :review_days, 0)) and
      valid_days?(Map.get(record, :retention_days, 0)) and
      valid_days?(Map.get(record, :age_days, 0))
  end

  defp valid_record?(_record), do: false

  defp valid_days?(days), do: is_integer(days) and days >= 0 and days <= @max_days

  defp evaluate_record(record) do
    reasons =
      []
      |> data_owner_reasons(record)
      |> system_owner_reasons(record)
      |> custodian_reasons(record)
      |> user_reasons(record)
      |> collection_reasons(record)
      |> processing_reasons(record)
      |> retention_reasons(record)
      |> reuse_reasons(record)
      |> storage_reasons(record)

    %{
      kind: record.kind,
      sensitive: Map.get(record, :sensitive, false),
      destination: Map.get(record, :destination, :internal_same_class),
      decision: decide(reasons),
      reasons: reasons,
      score: max(0, 100 - 10 * length(reasons))
    }
  end

  defp data_owner_reasons(reasons, %{kind: :data_owner} = record) do
    reasons
    |> add_unless(Map.get(record, :management_role, false), :owner_not_management)
    |> add_unless(Map.get(record, :classification_assigned, false), :classification_unassigned)
    |> add_unless(Map.get(record, :controls_ensured, false), :controls_unensured)
    |> add_if(
      Map.get(record, :review_days, 0) == 0 or Map.get(record, :review_days, 0) > 365,
      :access_review_overdue
    )
    |> add_unless(Map.get(record, :access_approver, false), :access_approver_missing)
    |> add_unless(Map.get(record, :deputy_named, false), :deputy_unnamed)
    |> add_unless(Map.get(record, :accountability_retained, false), :accountability_delegated)
  end

  defp data_owner_reasons(reasons, _record), do: reasons

  defp system_owner_reasons(reasons, %{kind: :system_owner} = record) do
    reasons
    |> add_unless(Map.get(record, :security_plan, false), :security_plan_missing)
    |> add_unless(Map.get(record, :plan_maintained, false), :plan_unmaintained)
    |> add_unless(Map.get(record, :training_ensured, false), :training_unensured)
    |> add_unless(Map.get(record, :update_on_change, false), :plan_stale_on_change)
    |> add_unless(Map.get(record, :controls_assessed, false), :controls_unassessed)
    |> add_unless(Map.get(record, :custodian_delegated, false), :custodian_undelegated)
    |> add_unless(Map.get(record, :data_owner_coordinated, false), :data_owner_uncoordinated)
  end

  defp system_owner_reasons(reasons, _record), do: reasons

  defp custodian_reasons(reasons, %{kind: :custodian} = record) do
    reasons
    |> add_unless(Map.get(record, :owner_directed, false), :not_owner_directed)
    |> add_unless(Map.get(record, :backups_tested, false), :backups_untested)
    |> add_unless(Map.get(record, :restore_tested, false), :restore_untested)
    |> add_unless(Map.get(record, :patching_current, false), :patching_stale)
    |> add_unless(Map.get(record, :endpoint_maintained, false), :endpoint_unmaintained)
    |> add_unless(
      Map.get(record, :classification_administered, false),
      :classification_unadministered
    )
    |> add_if(Map.get(record, :decision_authority, false), :custodian_decides)
  end

  defp custodian_reasons(reasons, _record), do: reasons

  defp user_reasons(reasons, %{kind: :user} = record) do
    reasons
    |> add_unless(Map.get(record, :access_granted, false), :access_ungranted)
    |> add_unless(Map.get(record, :policy_adhered, false), :policy_unadhered)
    |> add_unless(Map.get(record, :acceptable_use, false), :acceptable_use_undefined)
    |> add_unless(Map.get(record, :labels_used, false), :labels_unused)
    |> add_unless(Map.get(record, :strong_password, false), :weak_password)
    |> add_unless(Map.get(record, :workstation_locked, false), :workstation_unlocked)
    |> add_unless(Map.get(record, :trained, false), :user_untrained)
    |> add_unless(Map.get(record, :incident_reporting, false), :incident_unreported)
    |> add_if(Map.get(record, :credential_sharing, false), :credentials_shared)
    |> add_unless(Map.get(record, :company_use_only, false), :non_company_use)
  end

  defp user_reasons(reasons, _record), do: reasons

  defp collection_reasons(reasons, %{kind: :collection} = record) do
    reasons
    |> add_unless(Map.get(record, :minimum_necessary, false), :collection_excessive)
    |> add_unless(Map.get(record, :lawful_fair, false), :collection_unlawful)
    |> add_if(
      Map.get(record, :sensitive, false) and not Map.get(record, :subject_knowledge, false),
      :subject_uninformed
    )
    |> add_unless(Map.get(record, :purpose_defined, false), :purpose_undefined)
    |> add_unless(Map.get(record, :quality_current, false), :quality_stale)
    |> add_unless(Map.get(record, :roles_defined, false), :collection_roles_undefined)
  end

  defp collection_reasons(reasons, _record), do: reasons

  defp processing_reasons(reasons, %{kind: :processing} = record) do
    external = Map.get(record, :external_processor, false)

    reasons
    |> add_unless(Map.get(record, :controller_accountable, false), :controller_unaccountable)
    |> add_if(external and not Map.get(record, :written_contract, false), :contract_missing)
    |> add_if(external and not Map.get(record, :instructions_only, false), :instructions_unbound)
    |> add_if(external and not Map.get(record, :security_terms, false), :security_terms_missing)
    |> add_if(
      external and not Map.get(record, :processor_security_verified, false),
      :processor_security_unverified
    )
  end

  defp processing_reasons(reasons, _record), do: reasons

  defp retention_reasons(reasons, %{kind: :retention} = record) do
    retention = Map.get(record, :retention_days, 0)

    reasons
    |> add_if(retention == 0, :retention_unbounded)
    |> add_unless(Map.get(record, :destruction_defined, false), :destruction_undefined)
    |> add_unless(Map.get(record, :consistent_policy, false), :policy_inconsistent)
    |> add_if(
      Map.get(record, :legal_hold, false) and Map.get(record, :destruction_scheduled, false),
      :legal_hold_destruction
    )
    |> add_unless(Map.get(record, :central_stores_covered, false), :central_stores_uncovered)
    |> add_unless(Map.get(record, :local_archives_covered, false), :local_archives_uncovered)
    |> add_unless(Map.get(record, :purge_after_expiry, false), :purge_undefined)
    |> add_if(
      retention > 0 and Map.get(record, :age_days, 0) > retention and
        not Map.get(record, :legal_hold, false),
      :retention_expired_unpurged
    )
  end

  defp retention_reasons(reasons, _record), do: reasons

  defp reuse_reasons(reasons, %{kind: :reuse} = record) do
    media = Map.get(record, :media, :hard_drive)
    method = Map.get(record, :sanitization, :none)
    destination = Map.get(record, :destination, :internal_same_class)

    reasons
    |> add_unless(Map.get(record, :classification_known, false), :media_classification_unknown)
    |> add_unless(Map.get(record, :remanence_assessed, false), :remanence_unassessed)
    |> add_unless(Map.get(record, :copies_inventoried, false), :copies_uninventoried)
    |> add_if(method == :none, :media_unsanitized)
    |> add_if(
      method == :purging and media in [:paper, :optical, :flash, :memory],
      :method_media_mismatch
    )
    |> add_if(
      media == :paper and method not in [:none, :destruction],
      :paper_not_destroyed
    )
    |> add_if(
      destination == :external and method == :clearing,
      :external_clearing_insufficient
    )
    |> add_if(
      destination == :internal_lower_class and method == :clearing,
      :downgrade_clearing_insufficient
    )
    |> add_unless(Map.get(record, :sanitization_verified, false), :sanitization_unverified)
  end

  defp reuse_reasons(reasons, _record), do: reasons

  defp storage_reasons(reasons, %{kind: :storage} = record) do
    class = Map.get(record, :storage_class, :secondary)
    volatile = class in @volatile

    reasons
    |> add_unless(Map.get(record, :volatility_known, false), :volatility_unknown)
    |> add_if(volatile and not Map.get(record, :power_loss_plan, false), :power_loss_unplanned)
    |> add_if(
      volatile and Map.get(record, :expects_persistence, false),
      :volatile_persistence_expected
    )
    |> add_if(
      Map.get(record, :keys_in_memory, false) and
        not Map.get(record, :cold_boot_considered, false),
      :cold_boot_unconsidered
    )
    |> add_if(
      Map.get(record, :keys_in_memory, false) and not Map.get(record, :zeroize_on_lock, false),
      :keys_not_zeroized
    )
    |> add_if(
      class == :sequential and Map.get(record, :access_pattern, :random) == :random,
      :sequential_random_access
    )
  end

  defp storage_reasons(reasons, _record), do: reasons

  @deny_reasons [
    :accountability_delegated,
    :classification_unassigned,
    :custodian_decides,
    :access_ungranted,
    :credentials_shared,
    :collection_unlawful,
    :controller_unaccountable,
    :contract_missing,
    :legal_hold_destruction,
    :media_unsanitized,
    :external_clearing_insufficient,
    :volatile_persistence_expected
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
