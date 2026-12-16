defmodule AEliteEstrangeira.Illuminati.SecurityModels do
  @moduledoc """
  Deterministic security model decision across scoping,
  mandatory access, operating modes and information flow.

  A standard is scoped before it is applied: controls that
  match no technology in the environment leave scope with a
  recorded justification, controls that cannot apply directly
  carry a compensating control, and every kept control gets
  concrete parameters, approval and a review date, so cost
  never lands where no risk stands.

  Mandatory access is decided by the system, not the data
  owner: subject clearance must reach the object label, need
  to know narrows least privilege to the specific information,
  and no subject writes information down to a lower level.
  Operating modes state which subjects and objects coexist:
  dedicated holds one level with formal approval and need to
  know for everything, system-high admits many levels only
  for subjects cleared to the highest, compartmented adds
  technically enforced compartments, and multilevel lets a
  central mediator decide each subject to object access.

  Confidentiality flow forbids reading above clearance and
  writing below it, so compromised high code cannot leak
  downward; the strong variant pins a subject to one level,
  and tranquility keeps labels fixed or changes them only
  while the policy still holds. Integrity flow mirrors it:
  no reading from lower integrity, no writing to higher
  integrity, and updates flow from a trusted source down to
  endpoints, never back up. Lattice labels combine level
  with compartments, and clearance alone opens no
  compartment without specific read-in. Mediated integrity
  reaches objects only through certified programs running
  well-formed transactions under separation of duties.
  Secure states stay secure only through governed
  transitions, high actions stay unobservable from low
  outputs, flow classes bound movement between labels, and
  a conflict wall blocks any flow whose leak would create
  a conflict of interest. Counts stay integers.
  """

  @kinds [
    :control_scoping,
    :mandatory_access,
    :operating_mode,
    :confidentiality_flow,
    :integrity_flow,
    :lattice_access,
    :mediated_transaction,
    :state_transition,
    :conflict_wall
  ]
  @levels %{public: 0, internal: 1, confidential: 2, secret: 3, top_secret: 4}
  @modes [:dedicated, :system_high, :compartmented, :multilevel]
  @actions [:read, :write]
  @tranquility [:none, :weak, :strong]
  @boolean_fields [
    :applicable,
    :technology_present,
    :justification_recorded,
    :compensating_needed,
    :compensating_control,
    :parameter_defined,
    :tailoring_approved,
    :review_scheduled,
    :system_decides,
    :need_to_know,
    :least_privilege,
    :downgrade_requested,
    :formal_approval,
    :need_to_know_all,
    :technically_enforced,
    :mediator_decides,
    :strong_variant,
    :label_change_requested,
    :policy_preserved,
    :update_distribution,
    :source_trusted,
    :reverse_update_flow,
    :read_in_granted,
    :direct_access,
    :well_formed_transaction,
    :certified_program,
    :duties_separated,
    :consistency_checked,
    :secure_initial_state,
    :transition_policy_defined,
    :invariant_preserved,
    :high_action_observable_by_low,
    :flow_class_defined,
    :same_conflict_class,
    :different_party,
    :wall_enforced,
    :flow_crosses_wall
  ]
  @max_records 64
  @max_compartments 32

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
           multilevel: Enum.count(evaluated, &(&1.mode == :multilevel)),
           compartmented: Enum.count(evaluated, &(&1.compartments > 0))
         }
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  defp valid_record?(%{} = record) do
    Map.get(record, :kind) in @kinds and
      Map.has_key?(@levels, Map.get(record, :subject_clearance, :internal)) and
      Map.has_key?(@levels, Map.get(record, :object_label, :internal)) and
      Map.has_key?(@levels, Map.get(record, :highest_level, :internal)) and
      Map.has_key?(@levels, Map.get(record, :subject_integrity, :internal)) and
      Map.has_key?(@levels, Map.get(record, :object_integrity, :internal)) and
      Map.get(record, :mode, :multilevel) in @modes and
      Map.get(record, :action, :read) in @actions and
      Map.get(record, :tranquility, :weak) in @tranquility and
      compartment_list?(Map.get(record, :subject_compartments, [])) and
      compartment_list?(Map.get(record, :object_compartments, [])) and
      Enum.all?(@boolean_fields, fn field -> is_boolean(Map.get(record, field, false)) end)
  end

  defp valid_record?(_record), do: false

  defp compartment_list?(compartments) do
    is_list(compartments) and length(compartments) <= @max_compartments and
      Enum.all?(compartments, &is_atom/1)
  end

  defp rank(level), do: Map.fetch!(@levels, level)
  defp clearance(record), do: rank(Map.get(record, :subject_clearance, :internal))
  defp label(record), do: rank(Map.get(record, :object_label, :internal))
  defp highest(record), do: rank(Map.get(record, :highest_level, :internal))

  defp compartments_missing?(record) do
    subject = Map.get(record, :subject_compartments, [])
    object = Map.get(record, :object_compartments, [])
    Enum.any?(object, &(&1 not in subject))
  end

  defp evaluate_record(record) do
    reasons =
      []
      |> scoping_reasons(record)
      |> mandatory_reasons(record)
      |> mode_reasons(record)
      |> confidentiality_reasons(record)
      |> integrity_reasons(record)
      |> lattice_reasons(record)
      |> mediated_reasons(record)
      |> state_reasons(record)
      |> wall_reasons(record)

    %{
      kind: record.kind,
      mode: Map.get(record, :mode, :multilevel),
      compartments: length(Map.get(record, :object_compartments, [])),
      decision: decide(reasons),
      reasons: reasons,
      score: max(0, 100 - 10 * length(reasons))
    }
  end

  defp scoping_reasons(reasons, %{kind: :control_scoping} = record) do
    applicable = Map.get(record, :applicable, false)

    reasons
    |> add_if(
      applicable and not Map.get(record, :technology_present, false),
      :control_without_technology
    )
    |> add_if(
      not applicable and not Map.get(record, :justification_recorded, false),
      :exclusion_unjustified
    )
    |> add_if(
      Map.get(record, :compensating_needed, false) and
        not Map.get(record, :compensating_control, false),
      :compensating_control_missing
    )
    |> add_if(applicable and not Map.get(record, :parameter_defined, false), :parameter_undefined)
    |> add_unless(Map.get(record, :tailoring_approved, false), :tailoring_unapproved)
    |> add_unless(Map.get(record, :review_scheduled, false), :review_unscheduled)
  end

  defp scoping_reasons(reasons, _record), do: reasons

  defp mandatory_reasons(reasons, %{kind: :mandatory_access} = record) do
    reasons
    |> add_unless(Map.get(record, :system_decides, false), :system_not_deciding)
    |> add_if(clearance(record) < label(record), :clearance_below_label)
    |> add_unless(Map.get(record, :need_to_know, false), :need_to_know_missing)
    |> add_unless(Map.get(record, :least_privilege, false), :excess_privilege)
    |> add_if(Map.get(record, :downgrade_requested, false), :downgrade_forbidden)
  end

  defp mandatory_reasons(reasons, _record), do: reasons

  defp mode_reasons(reasons, %{kind: :operating_mode} = record) do
    case Map.get(record, :mode, :multilevel) do
      :dedicated ->
        reasons
        |> add_if(clearance(record) < highest(record), :clearance_below_highest)
        |> add_unless(Map.get(record, :formal_approval, false), :formal_approval_missing)
        |> add_unless(Map.get(record, :need_to_know_all, false), :need_to_know_incomplete)

      :system_high ->
        add_if(reasons, clearance(record) < highest(record), :clearance_below_highest)

      :compartmented ->
        reasons
        |> add_if(clearance(record) < label(record), :clearance_below_label)
        |> add_if(compartments_missing?(record), :compartment_not_read_in)
        |> add_unless(Map.get(record, :technically_enforced, false), :compartment_policy_only)

      :multilevel ->
        reasons
        |> add_unless(Map.get(record, :mediator_decides, false), :mediator_absent)
        |> add_if(
          Map.get(record, :action, :read) == :read and clearance(record) < label(record),
          :read_above_clearance
        )
        |> add_if(
          Map.get(record, :action, :read) == :write and label(record) < clearance(record),
          :write_below_clearance
        )
    end
  end

  defp mode_reasons(reasons, _record), do: reasons

  defp confidentiality_reasons(reasons, %{kind: :confidentiality_flow} = record) do
    action = Map.get(record, :action, :read)
    tranquility = Map.get(record, :tranquility, :weak)
    changing = Map.get(record, :label_change_requested, false)

    reasons
    |> add_if(action == :read and clearance(record) < label(record), :read_above_clearance)
    |> add_if(action == :write and label(record) < clearance(record), :write_below_clearance)
    |> add_if(
      Map.get(record, :strong_variant, false) and clearance(record) != label(record),
      :single_level_required
    )
    |> add_if(tranquility == :strong and changing, :label_change_forbidden)
    |> add_if(
      tranquility == :weak and changing and not Map.get(record, :policy_preserved, false),
      :tranquility_broken
    )
  end

  defp confidentiality_reasons(reasons, _record), do: reasons

  defp integrity_reasons(reasons, %{kind: :integrity_flow} = record) do
    action = Map.get(record, :action, :read)
    subject = rank(Map.get(record, :subject_integrity, :internal))
    object = rank(Map.get(record, :object_integrity, :internal))

    reasons
    |> add_if(action == :read and object < subject, :read_below_integrity)
    |> add_if(action == :write and object > subject, :write_above_integrity)
    |> add_if(
      Map.get(record, :update_distribution, false) and
        not Map.get(record, :source_trusted, false),
      :untrusted_update_source
    )
    |> add_if(Map.get(record, :reverse_update_flow, false), :reverse_update_flow)
  end

  defp integrity_reasons(reasons, _record), do: reasons

  defp lattice_reasons(reasons, %{kind: :lattice_access} = record) do
    reasons
    |> add_if(clearance(record) < label(record), :clearance_below_label)
    |> add_if(compartments_missing?(record), :compartment_not_read_in)
    |> add_if(
      Map.get(record, :object_compartments, []) != [] and
        not Map.get(record, :read_in_granted, false),
      :read_in_not_granted
    )
  end

  defp lattice_reasons(reasons, _record), do: reasons

  defp mediated_reasons(reasons, %{kind: :mediated_transaction} = record) do
    reasons
    |> add_if(Map.get(record, :direct_access, false), :direct_object_access)
    |> add_unless(Map.get(record, :well_formed_transaction, false), :transaction_not_well_formed)
    |> add_unless(Map.get(record, :certified_program, false), :program_not_certified)
    |> add_unless(Map.get(record, :duties_separated, false), :duties_not_separated)
    |> add_unless(Map.get(record, :consistency_checked, false), :consistency_unchecked)
  end

  defp mediated_reasons(reasons, _record), do: reasons

  defp state_reasons(reasons, %{kind: :state_transition} = record) do
    reasons
    |> add_unless(Map.get(record, :secure_initial_state, false), :insecure_initial_state)
    |> add_unless(Map.get(record, :transition_policy_defined, false), :transition_ungoverned)
    |> add_unless(Map.get(record, :invariant_preserved, false), :insecure_transition)
    |> add_if(
      Map.get(record, :high_action_observable_by_low, false),
      :noninterference_broken
    )
    |> add_unless(Map.get(record, :flow_class_defined, false), :flow_class_undefined)
  end

  defp state_reasons(reasons, _record), do: reasons

  defp wall_reasons(reasons, %{kind: :conflict_wall} = record) do
    reasons
    |> add_unless(Map.get(record, :wall_enforced, false), :wall_unenforced)
    |> add_if(
      Map.get(record, :same_conflict_class, false) and
        Map.get(record, :different_party, false),
      :conflict_wall_breach
    )
    |> add_if(Map.get(record, :flow_crosses_wall, false), :flow_crosses_wall)
  end

  defp wall_reasons(reasons, _record), do: reasons

  @deny_reasons [
    :compensating_control_missing,
    :clearance_below_label,
    :clearance_below_highest,
    :need_to_know_missing,
    :downgrade_forbidden,
    :compartment_not_read_in,
    :read_above_clearance,
    :write_below_clearance,
    :single_level_required,
    :label_change_forbidden,
    :tranquility_broken,
    :read_below_integrity,
    :write_above_integrity,
    :untrusted_update_source,
    :reverse_update_flow,
    :read_in_not_granted,
    :direct_object_access,
    :insecure_initial_state,
    :insecure_transition,
    :noninterference_broken,
    :conflict_wall_breach,
    :flow_crosses_wall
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
