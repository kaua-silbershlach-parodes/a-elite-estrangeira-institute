defmodule AEliteEstrangeira.Illuminati.SoftwareDevelopmentSecurity do
  @moduledoc """
  Deterministic software development security decision.

  Security is planned from initiation, not retrofitted
  after delivery pressure has already fixed the design.
  The goals stay confidentiality, integrity and
  availability for both data and software, and a late
  security requirement is a finding because retrofits
  leave incomplete controls, clumsy interfaces, poor
  performance and higher cost. Developers and security
  specialists decide together; neither side alone sees
  the whole risk, and a release date never proves that
  security features work.

  Process maturity grows in five named levels, from
  ad hoc heroics to continuous improvement driven by
  measured feedback. The level informs honest estimates
  of cost, duration and final quality; it never replaces
  testing the product that was actually built.

  Sequential delivery closes each phase before the next
  begins and allows rework one phase back, with
  verification against the specification kept separate
  from validation against the real mission. Spiral
  delivery repeats widening cycles driven by project
  risk: risks are scored by impact and likelihood,
  prioritized, mitigated, and reviewed with committed
  stakeholders at every anchor point. A prototype is a
  disposable working model or mock-up that proves a
  concept through frequent feedback; when cost or
  viability fails, abandoning it is a correct outcome,
  and only validated behavior is promoted.

  Iterative delivery values people, working increments,
  customer collaboration and response to change, with
  pair review, frequent integration and gated deployment
  keeping feedback close to the code. Paired work checks
  the specification while it is written, sustainable pace
  exposes flawed estimates, and a small holistic team with
  a coach and a business owner avoids relay handoffs.
  Development tools support editing, debugging, building
  and defect avoidance, while operations is part of the
  product: consistent environments and shared ownership
  prevent environment faults from masquerading as code
  faults.

  A security lifecycle treats flaws as defects. Sixteen
  practices run from training and requirements through
  quality gates, risk assessment, design requirements,
  attack-surface analysis, threat modeling, approved
  toolchains, unsafe-function removal, static and dynamic
  analysis, fuzz testing, surface review, incident
  response planning, final review and release archiving.
  Secure design, conservative defaults, secure deployment
  and clear communications hold across the lifecycle;
  least privilege, defense in depth and unused services
  off by default are posture, not decoration.

  The software environment shapes what an exploit can
  reach. Client-server, three-tier and peer-to-peer
  architectures distribute trust differently: remote calls
  need authentication, authorization and validated input,
  and peers without central authority must still prove
  identity and integrity. Open and closed source describe
  visibility, while gratis and libre describe price and
  freedom to change; the axes are not interchangeable.
  Responsible disclosure is private, timely and free of
  legal threat; public exploit release before a patch is
  collateral damage. Authorization, code review, quality
  assurance before production, known-good releases, formal
  change control, logged production access, least
  privilege and layered defense remain in force when
  development and operations draw closer. Bounds checking,
  safe functions, checked arithmetic, reviewed privileged
  helpers and memory protections close the classic
  privilege-escalation and overflow paths.

  Memory faults are bounded before they become control
  flow. Input that exceeds its destination is rejected,
  arithmetic that exceeds its width is an error rather
  than a wrapped value, and steady memory growth is a
  leak signal against availability and confidentiality.
  A canary guards the return path: corruption found
  before return ends the operation instead of trusting
  a smashed frame, and safe library functions remove
  the unbounded copy at its source.

  Application controls cover input, processing and
  output together. Range and logic checks, self-checking
  digits, counts, hash totals and cross footing catch
  invalid work early; rejected work is revalidated on
  resubmission, processing limits and audit trails hold
  during execution, and reconciliation plus authorization
  verify what leaves. Preventive, detective and
  corrective controls layer across data, interfaces,
  interprocess communication and access. A sandbox keeps
  each process inside its own resource boundary, so one
  compromised unit cannot reach another unit or the
  system behind it.

  Configuration is a known baseline, shared from one
  repository base and audited for drift; without that
  baseline no change can be judged. Every code change
  is authorized, tested, recorded and reversible, with
  security review before implementation, separation of
  duties, and production data reached only through
  programs that log access. Static analysis finds the
  flaws that live in source patterns, while dynamic
  testing, quality assurance and user acceptance cover
  the behavior source alone cannot prove.

  Dynamic testing probes the running application as a
  black box, because fielded behavior hides flaws that
  source patterns never show. Quality assurance and
  user acceptance prove functionality and usability,
  and their predictable cases carry security checks
  for authentication, authorization, input, session,
  headers and error disclosure into every acceptance
  run. A concept index is a coverage checklist: every
  lettered cluster names an owning module, gaps are
  recorded instead of forgotten, and regression counts
  each checkpoint once, none collapsed. The closing
  clusters complete the alphabet: access, session,
  privacy, risk, recovery, defensive operation, network,
  secure engineering and governance each keep a named
  owner, so the index closes with no letter unassigned
  and no family left to memory alone.
  """

  @phases [
    :initiation_and_planning,
    :requirements_definition,
    :design_specification,
    :development_and_documentation,
    :testing_evaluation_acceptance
  ]

  @methodologies [
    :waterfall,
    :spiral,
    :prototyping,
    :rapid_application_development,
    :agile,
    :extreme_programming,
    :scrum
  ]

  @sdl_practices [
    {:core_security_training, :initiation_and_planning},
    {:security_requirements, :requirements_definition},
    {:quality_gates_bug_bars, :requirements_definition},
    {:security_privacy_risk_assessment, :requirements_definition},
    {:security_design_requirements, :design_specification},
    {:attack_surface_analysis, :design_specification},
    {:threat_modeling, :design_specification},
    {:approved_toolchain, :development_and_documentation},
    {:unsafe_functions_deprecated, :development_and_documentation},
    {:static_analysis, :development_and_documentation},
    {:dynamic_analysis, :testing_evaluation_acceptance},
    {:fuzz_testing, :testing_evaluation_acceptance},
    {:attack_surface_review, :testing_evaluation_acceptance},
    {:incident_response_plan, :release},
    {:final_security_review, :release},
    {:release_data_archive, :release}
  ]

  @architectures [:single_device, :client_server, :three_tier, :peer_to_peer]

  @source_models [
    :open_source,
    :closed_source,
    :gratis,
    :libre,
    :gratis_and_libre,
    :trial,
    :feature_limited
  ]

  @vulnerability_classes [:privilege_escalation, :buffer_overflow, :integer_overflow]

  @boolean_fields [
    :security_from_initiation,
    :confidentiality_goal,
    :integrity_goal,
    :availability_goal,
    :developer_security_collaboration,
    :security_tested_before_release,
    :requirements_verified,
    :mission_validated,
    :stakeholders_committed,
    :risks_reviewed_this_cycle,
    :mitigation_planned,
    :feedback_collected,
    :concept_proven,
    :viable_cost,
    :pair_review,
    :frequent_integration,
    :continuous_deployment,
    :gated_deployment,
    :customer_collaboration,
    :working_increments,
    :responds_to_change,
    :user_stories,
    :pair_spec_verification,
    :pair_role_rotation,
    :sustainable_pace,
    :customer_available,
    :detailed_unit_tests,
    :small_team,
    :coach_assigned,
    :business_owner_assigned,
    :holistic_ownership,
    :relay_handoffs_absent,
    :language_fit,
    :defect_avoidance_features,
    :editor_support,
    :debugger_support,
    :builder_support,
    :activity_support,
    :shared_ownership,
    :consistent_environments,
    :environment_parity_verified,
    :deployed_product_monitored,
    :update_path_efficient,
    :security_integrated,
    :core_security_training,
    :security_requirements,
    :quality_gates_bug_bars,
    :security_privacy_risk_assessment,
    :security_design_requirements,
    :attack_surface_analysis,
    :threat_modeling,
    :approved_toolchain,
    :unsafe_functions_deprecated,
    :static_analysis,
    :dynamic_analysis,
    :fuzz_testing,
    :attack_surface_review,
    :incident_response_plan,
    :final_security_review,
    :release_data_archive,
    :least_privilege_default,
    :defense_in_depth,
    :conservative_defaults,
    :unused_services_off,
    :risky_default_changes_absent,
    :deployment_guide,
    :management_tools,
    :analysis_tools,
    :patch_tooling,
    :communications_ready,
    :environment_known,
    :access_controls_defined,
    :remote_procedure_calls,
    :rpc_authenticated,
    :rpc_authorized,
    :rpc_input_validated,
    :peer_identity_verified,
    :peer_integrity_verified,
    :third_party_access_controlled,
    :private_notice,
    :reasonable_fix_window,
    :legal_threat_absent,
    :patch_available,
    :public_exploit_released,
    :bounty_offered,
    :authorized_personnel,
    :code_review,
    :qa_before_production,
    :known_good_release_library,
    :formal_change_control,
    :no_direct_production_data_access,
    :production_access_logged,
    :least_privilege,
    :layered_defense,
    :security_team_owns_security,
    :developers_support_operations,
    :bounds_checked,
    :safe_functions_only,
    :checked_arithmetic,
    :least_privilege_process,
    :privileged_helpers_reviewed,
    :dep_enabled,
    :aslr_enabled,
    :stack_canaries,
    :input_length_validated,
    :range_tests,
    :logical_checks,
    :self_checking_digits,
    :transaction_counts,
    :hash_totals,
    :cross_footing,
    :errors_logged,
    :rejection_revalidated,
    :processing_limits_enforced,
    :audit_trail,
    :output_reconciled,
    :output_authorized,
    :printed_output_handled,
    :preventive_controls,
    :detective_controls,
    :corrective_controls,
    :ipc_controls,
    :interface_controls,
    :data_controls,
    :process_isolation,
    :resource_boundary_enforced,
    :cross_process_access_blocked,
    :least_privilege_sandbox,
    :layered_sandbox_defense,
    :direct_system_resource_access,
    :bounds_safe_library,
    :unsafe_functions_replaced,
    :random_canary,
    :canary_checked_before_return,
    :heap_canary,
    :exit_on_canary_corruption,
    :baseline_documented,
    :shared_repository_base,
    :known_starting_configuration,
    :drift_detected,
    :configuration_audited,
    :change_authorized,
    :change_tested,
    :change_recorded,
    :backout_plan,
    :retest_after_change,
    :security_review_before_implementation,
    :separation_of_duties,
    :production_data_through_programs,
    :developer_direct_production_change,
    :static_analysis_patterns,
    :qa_acceptance_testing,
    :user_acceptance_testing,
    :static_findings_triaged,
    :authentication_tested_dynamically,
    :session_management_tested,
    :running_application_probed,
    :black_box_scope,
    :fielded_behavior_observed,
    :dynamic_findings_triaged,
    :source_only_testing,
    :functionality_tested,
    :usability_tested,
    :security_cases_in_qa,
    :predictable_security_cases,
    :acceptance_findings_triaged,
    :index_coverage_checked,
    :concept_owners_assigned,
    :concept_gaps_recorded,
    :regression_counted,
    :final_letters_covered,
    :closure_recorded
  ]

  @dynamic_test_cases [
    :authentication,
    :authorization,
    :input_validation,
    :session_management,
    :security_headers,
    :error_disclosure
  ]

  @concept_index %{
    a: [:risk_assessment, :access_control, :attack_exposure],
    b: [:security_models, :facility_security, :credential_authentication],
    c: [:compliance_policy, :certificate_lifecycle, :cipher_systems, :data_lifecycle],
    d: [:detection_lifecycle, :network_cryptography_defense, :monitoring_operations],
    e: [:endpoint_device_security, :endpoint_ir, :federated_identity],
    f: [:facility_security, :federated_identity, :network_forensics],
    g: [:compliance_policy, :credential_authentication],
    h: [:facility_security, :monitoring_operations, :attack_exposure],
    i: [:endpoint_ir, :access_control, :platform_database],
    j: [:software_development_security, :web_application_security],
    k: [:credential_authentication, :certificate_lifecycle],
    l: [:security_models, :access_control, :compliance_policy, :data_lifecycle],
    m: [:monitoring_operations, :credential_authentication, :risk_assessment],
    n: [:network_cryptography_defense, :network_forensics, :detection_lifecycle],
    o: [:baseline_operations, :monitoring_operations],
    p: [:personnel_security, :platform_database, :public_key_cryptography, :rights_privacy],
    q: [:security_assessment, :risk_assessment],
    r: [:risk_assessment, :data_lifecycle, :endpoint_ir],
    s: [:sessionizer, :security_models, :siem_dispatcher, :software_development_security],
    t: [:threat_model, :trusted_evaluation, :third_party_governance, :timeline],
    u: [:access_control, :software_development_security],
    v: [:endpoint_device_security, :security_assessment, :web_application_security],
    w: [:web_application_security, :win_event],
    x: [:attack_exposure, :cipher_systems],
    y: [:siem_analytics, :analytics],
    z: [:zeek_log, :network_forensics]
  }

  @concept_letters [
    :a, :b, :c, :d, :e, :f, :g, :h, :i, :j, :k, :l, :m,
    :n, :o, :p, :q, :r, :s, :t, :u, :v, :w, :x, :y, :z
  ]

  @control_stages [:input, :processing, :output]
  @canary_kinds [:terminator, :null, :random, :heap]

  def lifecycle_phases, do: @phases
  def dynamic_test_cases, do: @dynamic_test_cases
  def concept_index, do: @concept_index
  def concept_owners(letter), do: Map.get(@concept_index, letter, [])
  def concept_letters, do: @concept_letters

  def concept_index_closed? do
    Enum.all?(@concept_letters, fn letter -> concept_owners(letter) != [] end)
  end

  def dynamic_case_coverage(covered) when is_list(covered) do
    case Enum.reject(@dynamic_test_cases, &(&1 in covered)) do
      [] -> {:ok, :complete}
      missing -> {:error, missing: missing}
    end
  end

  def dynamic_case_coverage(_covered), do: {:error, :invalid_request}
  def methodologies, do: @methodologies
  def sdl_practices, do: Enum.map(@sdl_practices, &elem(&1, 0))
  def architectures, do: @architectures
  def source_models, do: @source_models
  def vulnerability_classes, do: @vulnerability_classes
  def control_stages, do: @control_stages
  def canary_kinds, do: @canary_kinds

  def bounded_input(input, capacity)
      when is_binary(input) and is_integer(capacity) and capacity >= 0 do
    if byte_size(input) <= capacity do
      {:ok, input}
    else
      {:error, :input_exceeds_capacity}
    end
  end

  def bounded_input(_input, _capacity), do: {:error, :invalid_request}

  def checked_add(left, right, bits)
      when is_integer(left) and is_integer(right) and bits in [8, 16, 32, 64] and
             left >= 0 and right >= 0 do
    limit = Integer.pow(2, bits)

    cond do
      left >= limit or right >= limit -> {:error, :operand_exceeds_width}
      left + right >= limit -> {:error, :integer_overflow}
      true -> {:ok, left + right}
    end
  end

  def checked_add(_left, _right, _bits), do: {:error, :invalid_request}

  def memory_leak_signal(samples) when is_list(samples) and length(samples) >= 3 do
    if Enum.all?(samples, &(is_number(&1) and &1 >= 0)) do
      strictly_growing =
        samples
        |> Enum.chunk_every(2, 1, :discard)
        |> Enum.all?(fn [earlier, later] -> later > earlier end)

      first = hd(samples)
      last = List.last(samples)
      growth = last - first

      signal =
        cond do
          not strictly_growing -> :stable
          first > 0 and last >= first * 2 -> :suspected_leak
          growth > 0 -> :growing
          true -> :stable
        end

      {:ok, %{signal: signal, growth: growth, samples: length(samples)}}
    else
      {:error, :invalid_request}
    end
  end

  def memory_leak_signal(_samples), do: {:error, :invalid_request}

  def canary_intact?(expected, observed)
      when is_binary(expected) and is_binary(observed) and byte_size(expected) > 0 do
    expected == observed
  end

  def canary_intact?(_expected, _observed), do: false

  def control_stage_profile(:input),
    do: %{
      checks: [:range, :logic, :self_checking_digits, :completeness],
      failure: :reject_and_revalidate
    }

  def control_stage_profile(:processing),
    do: %{checks: [:limits, :valid_transactions, :audit_trail], failure: :hold}

  def control_stage_profile(:output),
    do: %{
      checks: [:reconciliation, :authorization, :physical_handling],
      failure: :withhold_release
    }

  def control_stage_profile(_stage), do: nil

  def canary_profile(:terminator),
    do: %{placement: :before_return_pointer, strength: :standard, checked: :before_return}

  def canary_profile(:null),
    do: %{placement: :before_return_pointer, strength: :basic, checked: :before_return}

  def canary_profile(:random),
    do: %{placement: :before_return_pointer, strength: :strongest, checked: :before_return}

  def canary_profile(:heap),
    do: %{placement: :heap_allocation, strength: :standard, checked: :before_use}

  def canary_profile(_kind), do: nil

  def practice_phase(practice) do
    case List.keyfind(@sdl_practices, practice, 0) do
      {^practice, phase} -> phase
      nil -> nil
    end
  end

  def maturity_profile(1),
    do: %{name: :initial, process: :ad_hoc, depends_on_heroics: true, predictable: false}

  def maturity_profile(2),
    do: %{
      name: :managed,
      process: :basic_project_management,
      repeatable: true,
      predictable: false
    }

  def maturity_profile(3),
    do: %{
      name: :defined,
      process: :documented_standard,
      tailored_per_project: true,
      predictable: true
    }

  def maturity_profile(4),
    do: %{
      name: :quantitatively_managed,
      process: :measured,
      quantitatively_controlled: true,
      predictable: true
    }

  def maturity_profile(5),
    do: %{
      name: :optimizing,
      process: :continuous_improvement,
      feedback_driven: true,
      predictable: true
    }

  def maturity_profile(_level), do: nil

  def methodology_profile(:waterfall),
    do: %{
      sequence: :strict,
      customer_involvement: :low,
      scope_flexibility: :low,
      rework: :one_phase_back,
      late_defect_risk: :high
    }

  def methodology_profile(:spiral),
    do: %{
      sequence: :cyclic,
      customer_involvement: :per_cycle,
      scope_flexibility: :risk_driven,
      rework: :next_cycle,
      late_defect_risk: :managed_by_risk_review
    }

  def methodology_profile(:prototyping),
    do: %{
      sequence: :iterative_feedback,
      customer_involvement: :frequent,
      scope_flexibility: :fluid,
      rework: :continuous_refinement,
      disposable: true
    }

  def methodology_profile(:rapid_application_development),
    do: %{sequence: :phase_bound_prototyping, scope_flexibility: :low, design_risk: :poor_design}

  def methodology_profile(:agile),
    do: %{
      sequence: :iterative,
      customer_involvement: :frequent,
      scope_flexibility: :high,
      values: [
        :people_and_interaction,
        :working_software,
        :customer_collaboration,
        :responding_to_change
      ],
      practices: [:pair_programming, :continuous_integration, :continuous_deployment]
    }

  def methodology_profile(:extreme_programming),
    do: %{
      sequence: :iterative,
      customer_involvement: :continuous,
      scope_flexibility: :high,
      practices: [
        :user_stories,
        :paired_programming,
        :sustainable_pace,
        :customer_involvement,
        :detailed_unit_tests
      ]
    }

  def methodology_profile(:scrum),
    do: %{
      sequence: :iterative,
      customer_involvement: :frequent,
      scope_flexibility: :high,
      team: :small,
      ownership: :holistic,
      roles: [:scrum_team, :coach, :business_owner]
    }

  def methodology_profile(_methodology), do: nil

  def programming_tool_profile(:case),
    do: %{supports: [:development_activity], purpose: [:productivity, :defect_avoidance]}

  def programming_tool_profile(:ide),
    do: %{
      supports: [:editing, :debugging, :building],
      purpose: [:efficiency, :defect_avoidance],
      language_scope: :specific
    }

  def programming_tool_profile(_tool), do: nil

  def architecture_profile(:single_device),
    do: %{distribution: :none, central_authority: true, trust_boundary: :device}

  def architecture_profile(:client_server),
    do: %{distribution: :client_and_server, central_authority: true, trust_boundary: :server}

  def architecture_profile(:three_tier),
    do: %{
      distribution: :presentation_logic_data,
      central_authority: true,
      trust_boundary: :each_tier
    }

  def architecture_profile(:peer_to_peer),
    do: %{
      distribution: :equal_peers,
      central_authority: false,
      resilience: :high,
      integrity_challenge: :high
    }

  def architecture_profile(_architecture), do: nil

  def source_model_profile(:open_source),
    do: %{source_visible: true, public_scrutiny: true, price: :varies, may_modify: :license_bound}

  def source_model_profile(:closed_source),
    do: %{source_visible: false, public_scrutiny: false, price: :varies, may_modify: false}

  def source_model_profile(:gratis),
    do: %{source_visible: :varies, price: :free_of_charge, may_modify: :license_bound}

  def source_model_profile(:libre),
    do: %{source_visible: :varies, price: :varies, may_modify: true}

  def source_model_profile(:gratis_and_libre),
    do: %{source_visible: :varies, price: :free_of_charge, may_modify: true}

  def source_model_profile(:trial),
    do: %{source_visible: :varies, price: :payment_after_period, may_modify: :license_bound}

  def source_model_profile(:feature_limited),
    do: %{source_visible: :varies, price: :payment_for_full_function, may_modify: :license_bound}

  def source_model_profile(_model), do: nil

  def vulnerability_profile(:privilege_escalation),
    do: %{
      effect: :privilege_gain,
      typical_access: :local,
      defenses: [:least_privilege, :privileged_helper_review]
    }

  def vulnerability_profile(:buffer_overflow),
    do: %{
      effect: :memory_corruption,
      cause: :missing_bounds_checking,
      defenses: [:bounds_checking, :safe_functions, :dep, :aslr, :stack_canaries]
    }

  def vulnerability_profile(:integer_overflow),
    do: %{
      effect: :wrapped_arithmetic,
      cause: :unchecked_arithmetic,
      defenses: [:checked_arithmetic]
    }

  def vulnerability_profile(_class), do: nil

  def secure_pillar_profile(:design),
    do: %{focus: [:architecture, :threat_modeling, :vulnerability_elimination]}

  def secure_pillar_profile(:default),
    do: %{
      focus: [
        :least_privilege,
        :defense_in_depth,
        :conservative_defaults,
        :unused_services_off
      ]
    }

  def secure_pillar_profile(:deployment),
    do: %{focus: [:deployment_guide, :management_tools, :analysis_tools, :patch_tooling]}

  def secure_pillar_profile(:communications),
    do: %{focus: [:clear_guidance, :timely_notice, :accountable_ownership]}

  def secure_pillar_profile(_pillar), do: nil

  def waterfall_transition_allowed?(from, to)
      when from in @phases and to in @phases do
    from_index = Enum.find_index(@phases, &(&1 == from))
    to_index = Enum.find_index(@phases, &(&1 == to))
    to_index == from_index + 1 or to_index == from_index - 1
  end

  def waterfall_transition_allowed?(_from, _to), do: false

  def spiral_risk(impact, likelihood)
      when is_integer(impact) and impact in 1..5 and is_integer(likelihood) and
             likelihood in 1..5 do
    score = impact * likelihood

    priority =
      cond do
        score >= 15 -> :critical
        score >= 8 -> :high
        score >= 4 -> :medium
        true -> :low
      end

    %{score: score, priority: priority, mitigation_required: score >= 4}
  end

  def spiral_risk(_impact, _likelihood), do: nil

  def prototype_decision(%{} = prototype) do
    cond do
      not valid_booleans?(prototype) ->
        {:error, :invalid_request}

      not flag(prototype, :viable_cost) ->
        {:ok, %{decision: :abandon, reasons: [:cost_or_viability_failed]}}

      flag(prototype, :concept_proven) and flag(prototype, :feedback_collected) ->
        {:ok, %{decision: :promote_validated_behavior, reasons: []}}

      flag(prototype, :feedback_collected) ->
        {:ok, %{decision: :refine, reasons: [:concept_not_yet_proven]}}

      true ->
        {:ok, %{decision: :hold, reasons: [:feedback_absent]}}
    end
  end

  def prototype_decision(_prototype), do: {:error, :invalid_request}

  def evaluate(%{kind: :lifecycle_security} = request) do
    if valid_booleans?(request) do
      reasons =
        []
        |> add_unless(flag(request, :security_from_initiation), :security_retrofitted_late)
        |> add_unless(flag(request, :confidentiality_goal), :confidentiality_goal_absent)
        |> add_unless(flag(request, :integrity_goal), :integrity_goal_absent)
        |> add_unless(flag(request, :availability_goal), :availability_goal_absent)
        |> add_unless(
          flag(request, :developer_security_collaboration),
          :developer_security_siloed
        )
        |> add_unless(
          flag(request, :security_tested_before_release),
          :security_untested_at_release
        )

      {:ok, %{decision: decide(reasons, [:security_retrofitted_late]), reasons: reasons}}
    else
      {:error, :invalid_request}
    end
  end

  def evaluate(%{kind: :maturity, level: level}) do
    case maturity_profile(level) do
      nil -> {:error, :invalid_request}
      profile -> {:ok, %{decision: :allow, reasons: [], profile: profile}}
    end
  end

  def evaluate(%{kind: :methodology, methodology: methodology} = request) do
    cond do
      methodology not in @methodologies ->
        {:error, :invalid_request}

      not valid_booleans?(request) ->
        {:error, :invalid_request}

      true ->
        reasons =
          []
          |> add_unless(flag(request, :requirements_verified), :verification_absent)
          |> add_unless(flag(request, :mission_validated), :validation_absent)

        {:ok,
         %{
           decision: decide(reasons, []),
           reasons: reasons,
           profile: methodology_profile(methodology)
         }}
    end
  end

  def evaluate(%{kind: :spiral_cycle, impact: impact, likelihood: likelihood} = request) do
    risk = spiral_risk(impact, likelihood)

    cond do
      is_nil(risk) ->
        {:error, :invalid_request}

      not valid_booleans?(request) ->
        {:error, :invalid_request}

      true ->
        reasons =
          []
          |> add_unless(flag(request, :stakeholders_committed), :anchor_commitment_absent)
          |> add_unless(flag(request, :risks_reviewed_this_cycle), :cycle_risk_review_absent)
          |> add_if(
            risk.mitigation_required and not flag(request, :mitigation_planned),
            :risk_without_mitigation
          )

        {:ok,
         %{decision: decide(reasons, [:risk_without_mitigation]), reasons: reasons, risk: risk}}
    end
  end

  def evaluate(%{kind: :agile_delivery} = request) do
    gated_decision(
      request,
      [
        {:pair_review, :pair_review_absent},
        {:frequent_integration, :integration_not_frequent},
        {:customer_collaboration, :customer_collaboration_absent},
        {:working_increments, :working_increment_absent},
        {:responds_to_change, :change_response_absent}
      ],
      [],
      []
    )
    |> add_ungated_deployment(request)
  end

  def evaluate(%{kind: :extreme_programming} = request) do
    gated_decision(
      request,
      [
        {:user_stories, :user_story_absent},
        {:pair_spec_verification, :pair_verification_absent},
        {:pair_role_rotation, :pair_rotation_absent},
        {:sustainable_pace, :pace_unsustainable},
        {:customer_available, :customer_unavailable},
        {:detailed_unit_tests, :unit_tests_not_detailed}
      ],
      [],
      []
    )
  end

  def evaluate(%{kind: :scrum_team} = request) do
    gated_decision(
      request,
      [
        {:small_team, :team_not_small},
        {:coach_assigned, :coach_absent},
        {:business_owner_assigned, :business_owner_absent},
        {:holistic_ownership, :ownership_fragmented},
        {:relay_handoffs_absent, :relay_handoffs_present}
      ],
      [],
      []
    )
  end

  def evaluate(%{kind: :programming_tool, tool: tool} = request)
      when tool in [:case, :ide] do
    required =
      [
        {:language_fit, :language_misfit},
        {:defect_avoidance_features, :defect_avoidance_absent}
      ] ++
        if tool == :ide do
          [
            {:editor_support, :editor_absent},
            {:debugger_support, :debugger_absent},
            {:builder_support, :builder_absent}
          ]
        else
          [{:activity_support, :activity_support_absent}]
        end

    case gated_decision(request, required, [], []) do
      {:ok, result} -> {:ok, Map.put(result, :profile, programming_tool_profile(tool))}
      error -> error
    end
  end

  def evaluate(%{kind: :devops_delivery} = request) do
    gated_decision(
      request,
      [
        {:shared_ownership, :ownership_siloed},
        {:consistent_environments, :environments_inconsistent},
        {:environment_parity_verified, :environment_parity_unverified},
        {:deployed_product_monitored, :deployed_product_unmonitored},
        {:update_path_efficient, :update_path_inefficient},
        {:security_integrated, :security_not_integrated}
      ],
      [],
      [:security_not_integrated]
    )
  end

  def evaluate(%{kind: :secure_development_lifecycle} = request) do
    required =
      Enum.map(sdl_practices(), fn practice ->
        {practice, String.to_atom("#{practice}_absent")}
      end)

    gated_decision(
      request,
      required,
      [],
      [
        :quality_gates_bug_bars_absent,
        :unsafe_functions_deprecated_absent,
        :final_security_review_absent
      ]
    )
  end

  def evaluate(%{kind: :secure_by_default} = request) do
    gated_decision(
      request,
      [
        {:least_privilege_default, :default_privilege_excessive},
        {:defense_in_depth, :defense_not_layered},
        {:conservative_defaults, :defaults_not_conservative},
        {:unused_services_off, :unused_services_enabled},
        {:risky_default_changes_absent, :risky_default_change_present}
      ],
      [],
      [:unused_services_enabled, :risky_default_change_present]
    )
  end

  def evaluate(%{kind: :secure_deployment} = request) do
    gated_decision(
      request,
      [
        {:deployment_guide, :deployment_guide_absent},
        {:management_tools, :management_tools_absent},
        {:analysis_tools, :analysis_tools_absent},
        {:patch_tooling, :patch_tooling_absent},
        {:communications_ready, :communications_unready}
      ],
      [],
      []
    )
  end

  def evaluate(%{kind: :release_gate} = request) do
    gated_decision(
      request,
      [
        {:attack_surface_review, :attack_surface_review_absent},
        {:incident_response_plan, :incident_response_plan_absent},
        {:final_security_review, :final_security_review_absent},
        {:release_data_archive, :release_data_archive_absent}
      ],
      [],
      [:final_security_review_absent, :release_data_archive_absent]
    )
  end

  def evaluate(
        %{kind: :software_environment, architecture: architecture, source_model: source_model} =
          request
      )
      when architecture in @architectures and source_model in @source_models do
    required = [
      {:authorized_personnel, :personnel_unauthorized},
      {:environment_known, :environment_unknown},
      {:access_controls_defined, :access_controls_undefined}
    ]

    required =
      if flag(request, :remote_procedure_calls) do
        required ++
          [
            {:rpc_authenticated, :rpc_unauthenticated},
            {:rpc_authorized, :rpc_unauthorized},
            {:rpc_input_validated, :rpc_input_unvalidated}
          ]
      else
        required
      end

    required =
      if architecture == :peer_to_peer do
        required ++
          [
            {:peer_identity_verified, :peer_identity_unverified},
            {:peer_integrity_verified, :peer_integrity_unverified}
          ]
      else
        required
      end

    required =
      if source_model == :closed_source do
        required ++ [{:third_party_access_controlled, :third_party_access_uncontrolled}]
      else
        required
      end

    case gated_decision(request, required, [], [:rpc_unauthenticated, :peer_integrity_unverified]) do
      {:ok, result} ->
        {:ok,
         result
         |> Map.put(:architecture, architecture_profile(architecture))
         |> Map.put(:source_model, source_model_profile(source_model))}

      error ->
        error
    end
  end

  def evaluate(%{kind: :disclosure, channel: channel} = request)
      when channel in [:private, :public] do
    required =
      if channel == :private do
        [
          {:private_notice, :private_notice_absent},
          {:reasonable_fix_window, :fix_window_unreasonable},
          {:legal_threat_absent, :legal_threat_present}
        ]
      else
        [{:patch_available, :patch_unavailable_at_disclosure}]
      end

    gated_decision(
      request,
      required,
      [{:public_exploit_released, :public_exploit_before_patch}],
      [:legal_threat_present, :public_exploit_before_patch]
    )
  end

  def evaluate(%{kind: :development_principles} = request) do
    gated_decision(
      request,
      [
        {:authorized_personnel, :personnel_unauthorized},
        {:code_review, :code_review_absent},
        {:qa_before_production, :qa_bypassed},
        {:known_good_release_library, :release_library_untrusted},
        {:formal_change_control, :change_control_informal},
        {:no_direct_production_data_access, :direct_production_data_access},
        {:production_access_logged, :production_access_unlogged},
        {:least_privilege, :privilege_excessive},
        {:layered_defense, :defense_not_layered},
        {:security_team_owns_security, :security_ownership_blurred},
        {:developers_support_operations, :operations_support_absent}
      ],
      [],
      [:qa_bypassed, :direct_production_data_access]
    )
  end

  def evaluate(%{kind: :memory_safety} = request) do
    gated_decision(
      request,
      [
        {:bounds_checked, :bounds_unchecked},
        {:safe_functions_only, :unsafe_functions_retained},
        {:checked_arithmetic, :arithmetic_unchecked},
        {:least_privilege_process, :process_privilege_excessive},
        {:privileged_helpers_reviewed, :privileged_helpers_unreviewed},
        {:dep_enabled, :dep_disabled},
        {:aslr_enabled, :aslr_disabled},
        {:stack_canaries, :stack_canaries_absent},
        {:input_length_validated, :input_length_unvalidated}
      ],
      [],
      [:bounds_unchecked, :unsafe_functions_retained]
    )
  end

  def evaluate(%{kind: :application_controls} = request) do
    gated_decision(
      request,
      [
        {:range_tests, :range_tests_absent},
        {:logical_checks, :logical_checks_absent},
        {:self_checking_digits, :self_checking_digits_absent},
        {:transaction_counts, :transaction_counts_absent},
        {:hash_totals, :hash_totals_absent},
        {:cross_footing, :cross_footing_absent},
        {:errors_logged, :errors_unlogged},
        {:rejection_revalidated, :rejection_not_revalidated},
        {:processing_limits_enforced, :processing_limits_unenforced},
        {:audit_trail, :audit_trail_absent},
        {:output_reconciled, :output_unreconciled},
        {:output_authorized, :output_unauthorized},
        {:printed_output_handled, :printed_output_unhandled},
        {:preventive_controls, :preventive_controls_absent},
        {:detective_controls, :detective_controls_absent},
        {:corrective_controls, :corrective_controls_absent},
        {:ipc_controls, :ipc_controls_absent},
        {:interface_controls, :interface_controls_absent},
        {:data_controls, :data_controls_absent}
      ],
      [],
      [:range_tests_absent, :output_unauthorized]
    )
  end

  def evaluate(%{kind: :sandbox_isolation} = request) do
    gated_decision(
      request,
      [
        {:process_isolation, :process_not_isolated},
        {:resource_boundary_enforced, :resource_boundary_unenforced},
        {:cross_process_access_blocked, :cross_process_access_open},
        {:least_privilege_sandbox, :sandbox_privilege_excessive},
        {:layered_sandbox_defense, :sandbox_defense_not_layered}
      ],
      [{:direct_system_resource_access, :direct_system_resource_access}],
      [:resource_boundary_unenforced, :direct_system_resource_access]
    )
  end

  def evaluate(%{kind: :secure_libraries} = request) do
    gated_decision(
      request,
      [
        {:bounds_safe_library, :bounds_safe_library_absent},
        {:unsafe_functions_replaced, :unsafe_functions_not_replaced},
        {:random_canary, :random_canary_absent},
        {:canary_checked_before_return, :canary_unchecked_before_return},
        {:heap_canary, :heap_canary_absent},
        {:exit_on_canary_corruption, :canary_corruption_tolerated}
      ],
      [],
      [:unsafe_functions_not_replaced, :canary_unchecked_before_return]
    )
  end

  def evaluate(%{kind: :configuration_baseline} = request) do
    gated_decision(
      request,
      [
        {:baseline_documented, :baseline_undocumented},
        {:shared_repository_base, :repository_base_unshared},
        {:known_starting_configuration, :starting_configuration_unknown},
        {:drift_detected, :drift_undetected},
        {:configuration_audited, :configuration_unaudited}
      ],
      [],
      [:starting_configuration_unknown]
    )
  end

  def evaluate(%{kind: :code_change_control} = request) do
    gated_decision(
      request,
      [
        {:change_authorized, :change_unauthorized},
        {:change_tested, :change_untested},
        {:change_recorded, :change_unrecorded},
        {:backout_plan, :backout_plan_absent},
        {:retest_after_change, :retest_absent},
        {:security_review_before_implementation, :security_review_absent},
        {:separation_of_duties, :duties_not_separated},
        {:production_data_through_programs, :production_data_direct}
      ],
      [{:developer_direct_production_change, :developer_direct_production_change}],
      [:change_unauthorized, :developer_direct_production_change, :production_data_direct]
    )
  end

  def evaluate(%{kind: :software_security_testing} = request) do
    gated_decision(
      request,
      [
        {:static_analysis, :static_analysis_absent},
        {:static_analysis_patterns, :static_patterns_absent},
        {:static_findings_triaged, :static_findings_untriaged},
        {:dynamic_analysis, :dynamic_analysis_absent},
        {:authentication_tested_dynamically, :authentication_not_tested_dynamically},
        {:session_management_tested, :session_management_untested},
        {:qa_acceptance_testing, :qa_acceptance_absent},
        {:user_acceptance_testing, :user_acceptance_absent}
      ],
      [],
      [:static_analysis_absent, :dynamic_analysis_absent]
    )
  end

  def evaluate(%{kind: :dynamic_application_testing} = request) do
    gated_decision(
      request,
      [
        {:running_application_probed, :running_application_not_probed},
        {:black_box_scope, :black_box_scope_absent},
        {:fielded_behavior_observed, :fielded_behavior_unobserved},
        {:dynamic_findings_triaged, :dynamic_findings_untriaged},
        {:authentication_tested_dynamically, :authentication_not_tested_dynamically},
        {:session_management_tested, :session_management_untested}
      ],
      [{:source_only_testing, :source_only_testing}],
      [:running_application_not_probed, :source_only_testing]
    )
  end

  def evaluate(%{kind: :acceptance_security_testing} = request) do
    gated_decision(
      request,
      [
        {:qa_acceptance_testing, :qa_acceptance_absent},
        {:user_acceptance_testing, :user_acceptance_absent},
        {:functionality_tested, :functionality_untested},
        {:usability_tested, :usability_untested},
        {:security_cases_in_qa, :security_cases_absent_from_qa},
        {:predictable_security_cases, :security_cases_unpredictable},
        {:acceptance_findings_triaged, :acceptance_findings_untriaged}
      ],
      [],
      [:security_cases_absent_from_qa]
    )
  end

  def evaluate(%{kind: :concept_coverage} = request) do
    gated_decision(
      request,
      [
        {:index_coverage_checked, :index_coverage_unchecked},
        {:concept_owners_assigned, :concept_owners_unassigned},
        {:concept_gaps_recorded, :concept_gaps_unrecorded},
        {:regression_counted, :regression_uncounted}
      ],
      [],
      [:concept_gaps_unrecorded]
    )
  end

  def evaluate(%{kind: :concept_index_closure} = request) do
    gated_decision(
      request,
      [
        {:index_coverage_checked, :index_coverage_unchecked},
        {:final_letters_covered, :final_letters_uncovered},
        {:concept_owners_assigned, :concept_owners_unassigned},
        {:concept_gaps_recorded, :concept_gaps_unrecorded},
        {:regression_counted, :regression_uncounted},
        {:closure_recorded, :closure_unrecorded}
      ],
      [],
      [:final_letters_uncovered, :closure_unrecorded]
    )
  end

  def evaluate(%{kind: :prototype} = request), do: prototype_decision(request)
  def evaluate(_request), do: {:error, :invalid_request}

  defp gated_decision(request, required, forbidden, deny_reasons) do
    if valid_booleans?(request) do
      reasons =
        Enum.reduce(required, [], fn {field, reason}, acc ->
          add_unless(acc, flag(request, field), reason)
        end)

      reasons =
        Enum.reduce(forbidden, reasons, fn {field, reason}, acc ->
          add_if(acc, flag(request, field), reason)
        end)

      {:ok, %{decision: decide(reasons, deny_reasons), reasons: reasons}}
    else
      {:error, :invalid_request}
    end
  end

  defp add_ungated_deployment({:ok, result}, request) do
    if flag(request, :continuous_deployment) and not flag(request, :gated_deployment) do
      reasons = result.reasons ++ [:deployment_ungated]
      {:ok, %{result | decision: :deny, reasons: reasons}}
    else
      {:ok, result}
    end
  end

  defp add_ungated_deployment(error, _request), do: error

  defp valid_booleans?(record) do
    Enum.all?(@boolean_fields, fn field ->
      is_boolean(Map.get(record, field, false))
    end)
  end

  defp flag(record, field), do: Map.get(record, field, false) == true

  defp decide(reasons, deny_reasons) do
    cond do
      Enum.any?(reasons, &(&1 in deny_reasons)) -> :deny
      reasons == [] -> :allow
      true -> :hold
    end
  end

  defp add_unless(reasons, true, _reason), do: reasons
  defp add_unless(reasons, false, reason), do: reasons ++ [reason]
  defp add_if(reasons, true, reason), do: reasons ++ [reason]
  defp add_if(reasons, false, _reason), do: reasons
end
