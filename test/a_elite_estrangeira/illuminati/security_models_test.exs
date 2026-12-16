defmodule AEliteEstrangeira.Illuminati.SecurityModelsTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.SecurityModels

  defp scoping(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :control_scoping,
        applicable: true,
        technology_present: true,
        parameter_defined: true,
        tailoring_approved: true,
        review_scheduled: true
      },
      overrides
    )
  end

  defp mandatory(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :mandatory_access,
        subject_clearance: :secret,
        object_label: :confidential,
        system_decides: true,
        need_to_know: true,
        least_privilege: true
      },
      overrides
    )
  end

  defp mode(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :operating_mode,
        mode: :multilevel,
        subject_clearance: :secret,
        object_label: :secret,
        highest_level: :secret,
        mediator_decides: true
      },
      overrides
    )
  end

  defp confidentiality(overrides) do
    Map.merge(
      %{kind: :confidentiality_flow, subject_clearance: :secret, object_label: :secret},
      overrides
    )
  end

  defp integrity(overrides) do
    Map.merge(
      %{kind: :integrity_flow, subject_integrity: :secret, object_integrity: :secret},
      overrides
    )
  end

  defp lattice(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :lattice_access,
        subject_clearance: :top_secret,
        object_label: :secret,
        subject_compartments: [:alpha],
        object_compartments: [:alpha],
        read_in_granted: true
      },
      overrides
    )
  end

  defp mediated(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :mediated_transaction,
        well_formed_transaction: true,
        certified_program: true,
        duties_separated: true,
        consistency_checked: true
      },
      overrides
    )
  end

  defp state(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :state_transition,
        secure_initial_state: true,
        transition_policy_defined: true,
        invariant_preserved: true,
        flow_class_defined: true
      },
      overrides
    )
  end

  defp wall(overrides \\ %{}) do
    Map.merge(%{kind: :conflict_wall, wall_enforced: true}, overrides)
  end

  defp decision(record) do
    {:ok, %{records: [evaluated]}} = SecurityModels.evaluate(%{records: [record]})
    evaluated
  end

  test "scoped tailored control is allowed" do
    assert decision(scoping()).decision == :allow
  end

  test "exclusion without justification is held" do
    evaluated = decision(scoping(%{applicable: false}))
    assert evaluated.decision == :hold
    assert :exclusion_unjustified in evaluated.reasons
  end

  test "missing compensating control is denied" do
    evaluated = decision(scoping(%{compensating_needed: true}))
    assert evaluated.decision == :deny
    assert :compensating_control_missing in evaluated.reasons
  end

  test "mandatory access allows clearance at or above label" do
    assert decision(mandatory()).decision == :allow
  end

  test "mandatory access denies clearance below label" do
    evaluated = decision(mandatory(%{subject_clearance: :internal}))
    assert evaluated.decision == :deny
    assert :clearance_below_label in evaluated.reasons
  end

  test "mandatory access denies downgrade and missing need to know" do
    evaluated = decision(mandatory(%{downgrade_requested: true, need_to_know: false}))
    assert evaluated.decision == :deny
    assert :downgrade_forbidden in evaluated.reasons
    assert :need_to_know_missing in evaluated.reasons
  end

  test "dedicated mode needs clearance formal approval and full need to know" do
    evaluated =
      decision(mode(%{mode: :dedicated, formal_approval: true, need_to_know_all: true}))

    assert evaluated.decision == :allow
    assert decision(mode(%{mode: :dedicated})).decision == :hold
  end

  test "system high denies subjects below the highest level" do
    evaluated =
      decision(mode(%{mode: :system_high, subject_clearance: :internal, highest_level: :secret}))

    assert evaluated.decision == :deny
    assert :clearance_below_highest in evaluated.reasons
  end

  test "compartmented mode denies missing compartment read-in" do
    evaluated =
      decision(
        mode(%{
          mode: :compartmented,
          subject_compartments: [],
          object_compartments: [:alpha],
          technically_enforced: true
        })
      )

    assert evaluated.decision == :deny
    assert :compartment_not_read_in in evaluated.reasons
  end

  test "multilevel mediator allows same level and denies reading up" do
    assert decision(mode()).decision == :allow

    evaluated = decision(mode(%{subject_clearance: :internal}))
    assert evaluated.decision == :deny
    assert :read_above_clearance in evaluated.reasons
  end

  test "confidentiality flow denies writing below clearance" do
    evaluated = decision(confidentiality(%{action: :write, object_label: :internal}))
    assert evaluated.decision == :deny
    assert :write_below_clearance in evaluated.reasons
  end

  test "strong variant pins subject to one level" do
    evaluated = decision(confidentiality(%{strong_variant: true, object_label: :internal}))
    assert evaluated.decision == :deny
    assert :single_level_required in evaluated.reasons
  end

  test "strong tranquility forbids label change" do
    evaluated =
      decision(confidentiality(%{tranquility: :strong, label_change_requested: true}))

    assert evaluated.decision == :deny
    assert :label_change_forbidden in evaluated.reasons
  end

  test "weak tranquility requires the policy to still hold" do
    evaluated = decision(confidentiality(%{label_change_requested: true}))
    assert evaluated.decision == :deny
    assert :tranquility_broken in evaluated.reasons

    assert decision(confidentiality(%{label_change_requested: true, policy_preserved: true})).decision ==
             :allow
  end

  test "integrity flow denies reading below and writing above" do
    assert :read_below_integrity in decision(integrity(%{object_integrity: :internal})).reasons

    evaluated = decision(integrity(%{action: :write, object_integrity: :top_secret}))
    assert evaluated.decision == :deny
    assert :write_above_integrity in evaluated.reasons
  end

  test "updates flow down from a trusted source never back up" do
    assert decision(integrity(%{update_distribution: true, source_trusted: true})).decision ==
             :allow

    evaluated = decision(integrity(%{update_distribution: true, reverse_update_flow: true}))
    assert evaluated.decision == :deny
    assert :untrusted_update_source in evaluated.reasons
    assert :reverse_update_flow in evaluated.reasons
  end

  test "lattice clearance alone opens no compartment" do
    evaluated = decision(lattice(%{subject_compartments: []}))
    assert evaluated.decision == :deny
    assert :compartment_not_read_in in evaluated.reasons
    assert decision(lattice()).decision == :allow
  end

  test "mediated integrity denies direct object access" do
    assert decision(mediated()).decision == :allow
    evaluated = decision(mediated(%{direct_access: true}))
    assert evaluated.decision == :deny
    assert :direct_object_access in evaluated.reasons
  end

  test "secure state requires governed invariant preserving transitions" do
    assert decision(state()).decision == :allow
    evaluated = decision(state(%{invariant_preserved: false}))
    assert evaluated.decision == :deny
    assert :insecure_transition in evaluated.reasons
  end

  test "noninterference denies high actions observable from low" do
    evaluated = decision(state(%{high_action_observable_by_low: true}))
    assert evaluated.decision == :deny
    assert :noninterference_broken in evaluated.reasons
  end

  test "conflict wall blocks the other party in the same class" do
    assert decision(wall()).decision == :allow

    evaluated = decision(wall(%{same_conflict_class: true, different_party: true}))
    assert evaluated.decision == :deny
    assert :conflict_wall_breach in evaluated.reasons
  end

  test "summary counts decisions modes and compartments" do
    {:ok, result} =
      SecurityModels.evaluate(%{
        records: [mandatory(), lattice(), wall(%{flow_crosses_wall: true})]
      })

    assert result.summary.total == 3
    assert result.summary.allowed == 2
    assert result.summary.denied == 1
    assert result.summary.compartmented == 1
  end

  test "invalid requests are rejected" do
    assert SecurityModels.evaluate(%{records: []}) == {:error, :invalid_request}
    assert SecurityModels.evaluate(%{records: [%{kind: :unknown}]}) == {:error, :invalid_request}

    assert SecurityModels.evaluate(%{records: [mandatory(%{subject_clearance: :cosmic})]}) ==
             {:error, :invalid_request}

    assert SecurityModels.evaluate(:nope) == {:error, :invalid_request}
  end
end
