defmodule AEliteEstrangeira.Illuminati.SoftwareDevelopmentSecurityTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.SoftwareDevelopmentSecurity

  test "security planned through the lifecycle allows" do
    assert {:ok, %{decision: :allow, reasons: []}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :lifecycle_security,
               security_from_initiation: true,
               confidentiality_goal: true,
               integrity_goal: true,
               availability_goal: true,
               developer_security_collaboration: true,
               security_tested_before_release: true
             })
  end

  test "late retrofit denies and siloed teams hold" do
    assert {:ok, %{decision: :deny, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{kind: :lifecycle_security})

    assert :security_retrofitted_late in reasons
    assert :developer_security_siloed in reasons
    assert :security_untested_at_release in reasons
  end

  test "maturity levels are named and bounded" do
    assert SoftwareDevelopmentSecurity.maturity_profile(1).name == :initial
    assert SoftwareDevelopmentSecurity.maturity_profile(1).depends_on_heroics
    assert SoftwareDevelopmentSecurity.maturity_profile(3).name == :defined
    assert SoftwareDevelopmentSecurity.maturity_profile(5).name == :optimizing
    assert SoftwareDevelopmentSecurity.maturity_profile(5).feedback_driven
    assert SoftwareDevelopmentSecurity.maturity_profile(6) == nil
    assert SoftwareDevelopmentSecurity.maturity_profile(0) == nil

    assert {:error, :invalid_request} =
             SoftwareDevelopmentSecurity.evaluate(%{kind: :maturity, level: 9})
  end

  test "lifecycle phases run initiation to acceptance" do
    assert SoftwareDevelopmentSecurity.lifecycle_phases() == [
             :initiation_and_planning,
             :requirements_definition,
             :design_specification,
             :development_and_documentation,
             :testing_evaluation_acceptance
           ]
  end

  test "waterfall moves forward or one phase back only" do
    assert SoftwareDevelopmentSecurity.waterfall_transition_allowed?(
             :requirements_definition,
             :design_specification
           )

    assert SoftwareDevelopmentSecurity.waterfall_transition_allowed?(
             :design_specification,
             :requirements_definition
           )

    refute SoftwareDevelopmentSecurity.waterfall_transition_allowed?(
             :initiation_and_planning,
             :development_and_documentation
           )

    refute SoftwareDevelopmentSecurity.waterfall_transition_allowed?(
             :guess,
             :design_specification
           )
  end

  test "methodology profiles separate sequence and involvement" do
    assert SoftwareDevelopmentSecurity.methodology_profile(:waterfall).rework ==
             :one_phase_back

    assert SoftwareDevelopmentSecurity.methodology_profile(:spiral).sequence == :cyclic
    assert SoftwareDevelopmentSecurity.methodology_profile(:prototyping).disposable
    assert SoftwareDevelopmentSecurity.methodology_profile(:scrum).scope_flexibility == :high
    assert SoftwareDevelopmentSecurity.methodology_profile(:guess) == nil
    assert :agile in SoftwareDevelopmentSecurity.methodologies()
  end

  test "verification and validation are separate gates" do
    assert {:ok, %{decision: :hold, reasons: [:validation_absent]}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :methodology,
               methodology: :waterfall,
               requirements_verified: true
             })

    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :methodology,
               methodology: :spiral,
               requirements_verified: true,
               mission_validated: true
             })
  end

  test "spiral risk scores impact by likelihood" do
    assert SoftwareDevelopmentSecurity.spiral_risk(5, 3).priority == :critical
    assert SoftwareDevelopmentSecurity.spiral_risk(5, 3).mitigation_required
    assert SoftwareDevelopmentSecurity.spiral_risk(2, 2).priority == :medium
    assert SoftwareDevelopmentSecurity.spiral_risk(1, 1).priority == :low
    assert SoftwareDevelopmentSecurity.spiral_risk(0, 3) == nil
    assert SoftwareDevelopmentSecurity.spiral_risk(3, 6) == nil
  end

  test "spiral cycle without mitigation denies" do
    assert {:ok, %{decision: :deny, reasons: reasons, risk: %{score: 20}}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :spiral_cycle,
               impact: 5,
               likelihood: 4,
               stakeholders_committed: true,
               risks_reviewed_this_cycle: true
             })

    assert :risk_without_mitigation in reasons

    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :spiral_cycle,
               impact: 5,
               likelihood: 4,
               stakeholders_committed: true,
               risks_reviewed_this_cycle: true,
               mitigation_planned: true
             })
  end

  test "prototype promotes only proven viable behavior" do
    assert {:ok, %{decision: :promote_validated_behavior}} =
             SoftwareDevelopmentSecurity.prototype_decision(%{
               viable_cost: true,
               concept_proven: true,
               feedback_collected: true
             })

    assert {:ok, %{decision: :refine}} =
             SoftwareDevelopmentSecurity.prototype_decision(%{
               viable_cost: true,
               feedback_collected: true
             })

    assert {:ok, %{decision: :abandon}} =
             SoftwareDevelopmentSecurity.prototype_decision(%{
               concept_proven: true,
               feedback_collected: true
             })

    assert {:ok, %{decision: :hold, reasons: [:feedback_absent]}} =
             SoftwareDevelopmentSecurity.prototype_decision(%{viable_cost: true})
  end

  test "invalid requests are rejected" do
    assert SoftwareDevelopmentSecurity.evaluate(%{kind: :unknown}) ==
             {:error, :invalid_request}

    assert SoftwareDevelopmentSecurity.evaluate(%{
             kind: :lifecycle_security,
             security_from_initiation: "yes"
           }) == {:error, :invalid_request}

    assert SoftwareDevelopmentSecurity.evaluate("nope") == {:error, :invalid_request}
    assert SoftwareDevelopmentSecurity.prototype_decision("nope") == {:error, :invalid_request}
  end
end
