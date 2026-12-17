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

  test "agile xp and scrum profiles are distinct" do
    assert :pair_programming in SoftwareDevelopmentSecurity.methodology_profile(:agile).practices

    assert :user_stories in SoftwareDevelopmentSecurity.methodology_profile(:extreme_programming).practices

    assert SoftwareDevelopmentSecurity.methodology_profile(:scrum).ownership == :holistic
    assert :business_owner in SoftwareDevelopmentSecurity.methodology_profile(:scrum).roles
  end

  test "agile delivery allows gated deployment and denies ungated deployment" do
    base = %{
      kind: :agile_delivery,
      pair_review: true,
      frequent_integration: true,
      customer_collaboration: true,
      working_increments: true,
      responds_to_change: true,
      continuous_deployment: true
    }

    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(Map.put(base, :gated_deployment, true))

    assert {:ok, %{decision: :deny, reasons: [:deployment_ungated]}} =
             SoftwareDevelopmentSecurity.evaluate(base)
  end

  test "extreme programming needs stories pairing pace customer and tests" do
    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :extreme_programming,
               user_stories: true,
               pair_spec_verification: true,
               pair_role_rotation: true,
               sustainable_pace: true,
               customer_available: true,
               detailed_unit_tests: true
             })

    assert {:ok, %{decision: :hold, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{kind: :extreme_programming})

    assert :pace_unsustainable in reasons
  end

  test "scrum team needs coach owner and holistic ownership" do
    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :scrum_team,
               small_team: true,
               coach_assigned: true,
               business_owner_assigned: true,
               holistic_ownership: true,
               relay_handoffs_absent: true
             })
  end

  test "programming tools separate case support from ide workspace" do
    assert SoftwareDevelopmentSecurity.programming_tool_profile(:ide).supports ==
             [:editing, :debugging, :building]

    assert {:ok, %{decision: :allow, profile: %{language_scope: :specific}}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :programming_tool,
               tool: :ide,
               language_fit: true,
               defect_avoidance_features: true,
               editor_support: true,
               debugger_support: true,
               builder_support: true
             })

    assert {:error, :invalid_request} =
             SoftwareDevelopmentSecurity.evaluate(%{kind: :programming_tool, tool: :guess})
  end

  test "devops treats deployed product and environment as the product" do
    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :devops_delivery,
               shared_ownership: true,
               consistent_environments: true,
               environment_parity_verified: true,
               deployed_product_monitored: true,
               update_path_efficient: true,
               security_integrated: true
             })

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{kind: :devops_delivery})

    assert :security_not_integrated in reasons
  end

  test "security lifecycle catalog has sixteen phase mapped practices" do
    assert length(SoftwareDevelopmentSecurity.sdl_practices()) == 16

    assert SoftwareDevelopmentSecurity.practice_phase(:core_security_training) ==
             :initiation_and_planning

    assert SoftwareDevelopmentSecurity.practice_phase(:final_security_review) == :release
    assert SoftwareDevelopmentSecurity.practice_phase(:guess) == nil
  end

  test "security lifecycle allows only complete practice coverage" do
    request =
      SoftwareDevelopmentSecurity.sdl_practices()
      |> Map.new(&{&1, true})
      |> Map.put(:kind, :secure_development_lifecycle)

    assert {:ok, %{decision: :allow, reasons: []}} =
             SoftwareDevelopmentSecurity.evaluate(request)

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{kind: :secure_development_lifecycle})

    assert :quality_gates_bug_bars_absent in reasons
    assert :unsafe_functions_deprecated_absent in reasons
  end

  test "secure defaults deny unused services and risky changes" do
    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :secure_by_default,
               least_privilege_default: true,
               defense_in_depth: true,
               conservative_defaults: true,
               unused_services_off: true,
               risky_default_changes_absent: true
             })

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{kind: :secure_by_default})

    assert :unused_services_enabled in reasons
    assert :risky_default_change_present in reasons
    assert :least_privilege in SoftwareDevelopmentSecurity.secure_pillar_profile(:default).focus
  end

  test "secure deployment and release gate are separate decisions" do
    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :secure_deployment,
               deployment_guide: true,
               management_tools: true,
               analysis_tools: true,
               patch_tooling: true,
               communications_ready: true
             })

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{kind: :release_gate})

    assert :final_security_review_absent in reasons
    assert :release_data_archive_absent in reasons
  end

  test "architecture and source profiles separate trust price and freedom" do
    assert SoftwareDevelopmentSecurity.architecture_profile(:peer_to_peer).central_authority ==
             false

    assert SoftwareDevelopmentSecurity.source_model_profile(:gratis).price == :free_of_charge
    assert SoftwareDevelopmentSecurity.source_model_profile(:libre).may_modify

    assert SoftwareDevelopmentSecurity.source_model_profile(:closed_source).source_visible ==
             false
  end

  test "software environment gates remote calls and peer integrity" do
    base = %{
      kind: :software_environment,
      architecture: :peer_to_peer,
      source_model: :open_source,
      authorized_personnel: true,
      environment_known: true,
      access_controls_defined: true,
      remote_procedure_calls: true,
      rpc_authenticated: true,
      rpc_authorized: true,
      rpc_input_validated: true,
      peer_identity_verified: true,
      peer_integrity_verified: true
    }

    assert {:ok, %{decision: :allow, architecture: %{resilience: :high}}} =
             SoftwareDevelopmentSecurity.evaluate(base)

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               base
               | rpc_authenticated: false,
                 peer_integrity_verified: false
             })

    assert :rpc_unauthenticated in reasons
    assert :peer_integrity_unverified in reasons
  end

  test "responsible disclosure protects researcher and public" do
    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :disclosure,
               channel: :private,
               private_notice: true,
               reasonable_fix_window: true,
               legal_threat_absent: true,
               bounty_offered: true
             })

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :disclosure,
               channel: :public,
               public_exploit_released: true
             })

    assert :patch_unavailable_at_disclosure in reasons
    assert :public_exploit_before_patch in reasons
  end

  test "development principles keep qa and production boundaries" do
    request = %{
      kind: :development_principles,
      authorized_personnel: true,
      code_review: true,
      qa_before_production: true,
      known_good_release_library: true,
      formal_change_control: true,
      no_direct_production_data_access: true,
      production_access_logged: true,
      least_privilege: true,
      layered_defense: true,
      security_team_owns_security: true,
      developers_support_operations: true
    }

    assert {:ok, %{decision: :allow}} = SoftwareDevelopmentSecurity.evaluate(request)

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{kind: :development_principles})

    assert :qa_bypassed in reasons
    assert :direct_production_data_access in reasons
  end

  test "memory safety bounds input arithmetic privilege and execution" do
    assert SoftwareDevelopmentSecurity.vulnerability_profile(:buffer_overflow).cause ==
             :missing_bounds_checking

    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :memory_safety,
               bounds_checked: true,
               safe_functions_only: true,
               checked_arithmetic: true,
               least_privilege_process: true,
               privileged_helpers_reviewed: true,
               dep_enabled: true,
               aslr_enabled: true,
               stack_canaries: true,
               input_length_validated: true
             })

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{kind: :memory_safety})

    assert :bounds_unchecked in reasons
    assert :unsafe_functions_retained in reasons
  end

  test "bounded input and checked arithmetic refuse overflow" do
    assert {:ok, "operator"} = SoftwareDevelopmentSecurity.bounded_input("operator", 20)

    assert {:error, :input_exceeds_capacity} =
             SoftwareDevelopmentSecurity.bounded_input(String.duplicate("a", 21), 20)

    assert {:ok, 255} = SoftwareDevelopmentSecurity.checked_add(254, 1, 8)
    assert {:error, :integer_overflow} = SoftwareDevelopmentSecurity.checked_add(255, 1, 8)
    assert {:error, :operand_exceeds_width} = SoftwareDevelopmentSecurity.checked_add(256, 0, 8)
    assert {:error, :invalid_request} = SoftwareDevelopmentSecurity.checked_add(1, 1, 7)
  end

  test "memory growth and canary integrity are measured" do
    assert {:ok, %{signal: :suspected_leak, growth: 150}} =
             SoftwareDevelopmentSecurity.memory_leak_signal([100, 160, 250])

    assert {:ok, %{signal: :stable}} =
             SoftwareDevelopmentSecurity.memory_leak_signal([100, 120, 110])

    assert SoftwareDevelopmentSecurity.canary_intact?(<<0, 10, 255>>, <<0, 10, 255>>)
    refute SoftwareDevelopmentSecurity.canary_intact?(<<0, 10, 255>>, <<0, 10, 0>>)
    assert SoftwareDevelopmentSecurity.canary_profile(:random).strength == :strongest

    assert SoftwareDevelopmentSecurity.control_stage_profile(:output).failure ==
             :withhold_release
  end

  test "application controls cover input processing and output" do
    request = %{
      kind: :application_controls,
      range_tests: true,
      logical_checks: true,
      self_checking_digits: true,
      transaction_counts: true,
      hash_totals: true,
      cross_footing: true,
      errors_logged: true,
      rejection_revalidated: true,
      processing_limits_enforced: true,
      audit_trail: true,
      output_reconciled: true,
      output_authorized: true,
      printed_output_handled: true,
      preventive_controls: true,
      detective_controls: true,
      corrective_controls: true,
      ipc_controls: true,
      interface_controls: true,
      data_controls: true
    }

    assert {:ok, %{decision: :allow}} = SoftwareDevelopmentSecurity.evaluate(request)

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{kind: :application_controls})

    assert :range_tests_absent in reasons
    assert :output_unauthorized in reasons
  end

  test "sandbox and secure libraries isolate and bound execution" do
    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :sandbox_isolation,
               process_isolation: true,
               resource_boundary_enforced: true,
               cross_process_access_blocked: true,
               least_privilege_sandbox: true,
               layered_sandbox_defense: true
             })

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :sandbox_isolation,
               direct_system_resource_access: true
             })

    assert :direct_system_resource_access in reasons

    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :secure_libraries,
               bounds_safe_library: true,
               unsafe_functions_replaced: true,
               random_canary: true,
               canary_checked_before_return: true,
               heap_canary: true,
               exit_on_canary_corruption: true
             })
  end

  test "configuration baseline and change control stay recorded" do
    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :configuration_baseline,
               baseline_documented: true,
               shared_repository_base: true,
               known_starting_configuration: true,
               drift_detected: true,
               configuration_audited: true
             })

    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :code_change_control,
               change_authorized: true,
               change_tested: true,
               change_recorded: true,
               backout_plan: true,
               retest_after_change: true,
               security_review_before_implementation: true,
               separation_of_duties: true,
               production_data_through_programs: true
             })

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :code_change_control,
               developer_direct_production_change: true
             })

    assert :developer_direct_production_change in reasons
  end

  test "software security testing pairs static patterns with behavior" do
    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :software_security_testing,
               static_analysis: true,
               static_analysis_patterns: true,
               static_findings_triaged: true,
               dynamic_analysis: true,
               authentication_tested_dynamically: true,
               session_management_tested: true,
               qa_acceptance_testing: true,
               user_acceptance_testing: true
             })

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{kind: :software_security_testing})

    assert :static_analysis_absent in reasons
    assert :dynamic_analysis_absent in reasons
  end

  test "dynamic testing probes the running application as a black box" do
    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :dynamic_application_testing,
               running_application_probed: true,
               black_box_scope: true,
               fielded_behavior_observed: true,
               dynamic_findings_triaged: true,
               authentication_tested_dynamically: true,
               session_management_tested: true
             })

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :dynamic_application_testing,
               source_only_testing: true
             })

    assert :running_application_not_probed in reasons
    assert :source_only_testing in reasons
  end

  test "acceptance testing carries predictable security cases" do
    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :acceptance_security_testing,
               qa_acceptance_testing: true,
               user_acceptance_testing: true,
               functionality_tested: true,
               usability_tested: true,
               security_cases_in_qa: true,
               predictable_security_cases: true,
               acceptance_findings_triaged: true
             })

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{kind: :acceptance_security_testing})

    assert :security_cases_absent_from_qa in reasons
  end

  test "dynamic case coverage names every missing case" do
    assert {:ok, :complete} =
             SoftwareDevelopmentSecurity.dynamic_case_coverage(
               SoftwareDevelopmentSecurity.dynamic_test_cases()
             )

    assert {:error, missing: missing} =
             SoftwareDevelopmentSecurity.dynamic_case_coverage([:authentication])

    assert :session_management in missing
    assert :error_disclosure in missing
    assert {:error, :invalid_request} = SoftwareDevelopmentSecurity.dynamic_case_coverage(:all)
  end

  test "concept index assigns owners and records gaps" do
    assert SoftwareDevelopmentSecurity.concept_owners(:a) != []
    assert SoftwareDevelopmentSecurity.concept_owners(:l) != []
    assert SoftwareDevelopmentSecurity.concept_owners(:m) != []
    assert SoftwareDevelopmentSecurity.concept_owners(:z) != []
    assert SoftwareDevelopmentSecurity.concept_index_closed?()
    assert length(SoftwareDevelopmentSecurity.concept_letters()) == 26

    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :concept_coverage,
               index_coverage_checked: true,
               concept_owners_assigned: true,
               concept_gaps_recorded: true,
               regression_counted: true
             })

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{kind: :concept_coverage})

    assert :concept_gaps_unrecorded in reasons
  end

  test "concept index closure requires final letters and recorded closure" do
    assert {:ok, %{decision: :allow}} =
             SoftwareDevelopmentSecurity.evaluate(%{
               kind: :concept_index_closure,
               index_coverage_checked: true,
               final_letters_covered: true,
               concept_owners_assigned: true,
               concept_gaps_recorded: true,
               regression_counted: true,
               closure_recorded: true
             })

    assert {:ok, %{decision: :deny, reasons: reasons}} =
             SoftwareDevelopmentSecurity.evaluate(%{kind: :concept_index_closure})

    assert :final_letters_uncovered in reasons
    assert :closure_unrecorded in reasons
  end
end
