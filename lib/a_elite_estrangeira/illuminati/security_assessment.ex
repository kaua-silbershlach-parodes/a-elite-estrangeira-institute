defmodule AEliteEstrangeira.Illuminati.SecurityAssessment do
  @moduledoc """
  Deterministic security assessment, audit and testing decisions.

  A holistic assessment joins technical testing, process review
  and audit. A scan alone never proves an environment secure:
  findings keep evidence state, validation, owner, age and
  retest separate, and accepted risk needs approval and expiry.

  Attack surface covers listening services and client software
  that receives external content. Discovery and fingerprinting
  preserve uncertainty, especially for filtered hosts, silent
  UDP services, spoofed banners and backported fixes.

  Key processes are measured by evidence, not by claim:
  accounts reviewed, grants approved, privileged accounts
  monitored and dormant accounts removed; backups proven
  by restore; log sources reviewed inside cadence before
  exfiltration; and awareness reaching every end user on
  a regular cadence. A process assessed without that
  evidence stays incomplete.

  Penetration engagements are business-first and narrower
  than a full assessment: compromise proves susceptibility,
  failure proves nothing. Reports exist to effect change,
  root cause prevents repeats, and compliance is measured
  against a standard without being security itself.

  Assessment modes stay distinct: vulnerability assessment,
  penetration testing, purple team, red team and adversary
  emulation differ in objective, defender awareness and
  evidence. Emulation is intelligence-led and never ready
  without measurable objectives, rules of engagement, a
  white cell, stop conditions and a closeout plan. Planning
  also needs a recorded trigger and governance decision,
  trusted agents with defined updates, assigned roles with
  an impartial coordinator, rules binding every party with
  communication limits, oversight, tested recovery and a
  hold on external notification for simulated events.
  Execution infrastructure is governed, not improvised:
  domains categorized before use, TLS on every domain,
  backends isolated behind redirectors, administrative
  interfaces restricted to exercise members, callback
  cadence and jitter declared for deconfliction, and host
  consistency checked. Reconnaissance separates passive
  collection from authorized active probing, credential
  exposure is checked by hash and count only, and
  human-targeting safeguards are defined before execution.
  Human-targeting delivery is measured, not improvised:
  campaign mode declared, recipient identity kept as hash
  only, report rate measured beside click and submission
  rates, sophistication tier declared before comparison,
  and expected indicators registered before delivery.
  Native interpreter chains are monitored as process
  lineage, execution policy is a safety net and never the
  sole control, beacon periodicity and session lifecycle
  are tracked by metadata, capability categories are
  classified for severity, and simulated exfiltration is
  separated from real data loss.
  Delivery vectors are gated separately: navigation,
  download and execution are distinct decisions, link
  destinations are verified in isolation, removable media
  is denied by default, device class changes alert, and
  unknown media is inspected away from production.
  Indicators are registered typed and hash-only, and the
  defender outcome is recorded per case. Initial access
  vectors are declared with detection mapped per vector;
  exploitation is a justified means, never the objective,
  with crash risk assessed, instability monitored, and
  external exposure inventoried before execution.

  Only metadata enters this module: kinds, counts, flags,
  scores and hashes. No raw identifier, credential, payload or
  content is accepted, stored or returned.
  """

  @pillars [:technical_testing, :process_assessment, :security_audit]
  @test_types [
    :vulnerability_assessment,
    :network_penetration,
    :web_penetration,
    :physical_penetration,
    :wireless_penetration,
    :source_code_analysis,
    :phishing_exercise,
    :password_assessment,
    :social_engineering,
    :client_side_penetration,
    :operations_evaluation,
    :process_assessment,
    :security_audit
  ]
  @assessment_modes [
    :vulnerability_assessment,
    :penetration_test,
    :purple_team,
    :red_team,
    :adversary_emulation,
    :tabletop_exercise,
    :security_audit
  ]
  @emulation_phases [
    :intelligence_selection,
    :planning,
    :rules_of_engagement,
    :infrastructure_validation,
    :execution,
    :closeout
  ]
  @emulation_triggers [
    :new_threat_intelligence,
    :documented_attack,
    :new_technique,
    :people_process_technology_change,
    :improvement_validation,
    :regulatory_requirement
  ]
  @exercise_roles [
    :governance,
    :project_management,
    :threat_intelligence,
    :risk_avoidance,
    :remediation_owner,
    :coordinator
  ]
  @audit_kinds [:internal, :external]
  @finding_statuses [:open, :remediating, :remediated, :accepted, :reopened]
  @evidence_states [:observed, :inferred_vulnerable, :behavior_confirmed, :exploited]
  @scan_methods [:version_inference, :active_interrogation, :exploitation]
  @protocols [:tcp, :udp]
  @port_states [:open, :closed, :filtered, :open_or_filtered, :unknown]
  @discovery_methods [
    :arp,
    :icmp_echo,
    :icmp_timestamp,
    :icmp_netmask,
    :tcp_probe,
    :udp_probe,
    :ipv6_neighbor,
    :passive_traffic
  ]
  @recon_sources [
    :network_addresses,
    :names,
    :telephone_numbers,
    :physical_addresses,
    :email_addresses,
    :username_patterns,
    :job_postings,
    :registration_records,
    :dns_records,
    :search_results,
    :social_disclosures
  ]
  @client_applications [
    :browser,
    :browser_extension,
    :email_client,
    :chat_client,
    :document_reader,
    :document_editor,
    :media_application,
    :runtime,
    :download_tool
  ]
  @penetration_scopes [
    :client_side,
    :server_side,
    :web_application,
    :wireless,
    :voice_channel,
    :physical_access,
    :social_engineering,
    :operations
  ]
  @penetration_phases [
    :business_authorization,
    :reconnaissance,
    :scanning,
    :vulnerability_assessment,
    :exploitation,
    :post_exploitation
  ]
  @operations_techniques [
    :voice_channel_sweep,
    :passive_traffic_observation,
    :voice_interception_risk,
    :emanation_monitoring,
    :discarded_media_search,
    :social_engineering
  ]
  @knowledge_levels [:zero, :partial, :full]
  @testing_methods [
    :black_box,
    :white_box,
    :gray_box,
    :code_review,
    :fuzzing,
    :web_application_testing,
    :interception_proxy,
    :phishing_campaign,
    :password_assessment
  ]
  @password_attack_types [
    :online_guessing,
    :dictionary,
    :incremental,
    :brute_force,
    :rainbow_table
  ]
  @key_security_processes [
    :account_management,
    :backup_recovery_verification,
    :log_review,
    :security_training_awareness,
    :disaster_recovery_business_continuity
  ]
  @max_findings 10_000
  @max_items 10_000
  @stale_assessment_days 365
  @stale_database_days 7

  def pillars, do: @pillars
  def test_types, do: @test_types
  def assessment_modes, do: @assessment_modes
  def emulation_phases, do: @emulation_phases
  def emulation_triggers, do: @emulation_triggers
  def exercise_roles, do: @exercise_roles
  def audit_kinds, do: @audit_kinds
  def finding_statuses, do: @finding_statuses
  def evidence_states, do: @evidence_states
  def scan_methods, do: @scan_methods
  def protocols, do: @protocols
  def port_states, do: @port_states
  def discovery_methods, do: @discovery_methods
  def recon_sources, do: @recon_sources
  def client_applications, do: @client_applications
  def penetration_scopes, do: @penetration_scopes
  def penetration_phases, do: @penetration_phases
  def operations_techniques, do: @operations_techniques
  def knowledge_levels, do: @knowledge_levels
  def testing_methods, do: @testing_methods
  def password_attack_types, do: @password_attack_types
  def key_security_processes, do: @key_security_processes

  def holistic_assessment(%{} = request) do
    with {:ok, completed} <- atom_subset(request, :completed_pillars, @pillars),
         {:ok, test_types} <- atom_subset(request, :test_types, @test_types),
         {:ok, critical_assets} <- count(request, :critical_asset_count),
         {:ok, tested_assets} <- count(request, :tested_critical_asset_count),
         {:ok, age_days} <- count(request, :age_days) do
      missing = @pillars -- completed

      gaps =
        []
        |> add_if(missing != [], :missing_assessment_pillars)
        |> add_if(tested_assets < critical_assets, :critical_assets_untested)
        |> add_if(age_days > @stale_assessment_days, :assessment_stale)
        |> add_if(not flag(request, :scope_defined, false), :scope_undefined)
        |> add_if(not flag(request, :owner_assigned, false), :owner_unassigned)
        |> add_if(
          flag(request, :internal_only, false) and
            not flag(request, :external_exposure_reviewed, false),
          :external_exposure_unreviewed
        )
        |> add_if(
          test_types == [:vulnerability_assessment],
          :scan_alone_not_holistic
        )

      {:ok,
       %{
         holistic: gaps == [],
         completed_pillars: completed,
         missing_pillars: missing,
         test_types: test_types,
         critical_asset_coverage_percent: percent(tested_assets, critical_assets),
         age_days: age_days,
         gaps: Enum.reverse(gaps),
         remediation_roadmap_required: true,
         management_risk_decision_required: true
       }}
    end
  end

  def holistic_assessment(_request), do: {:error, :invalid_request}

  def prioritize_findings(%{} = request) do
    with {:ok, findings} <- findings(request) do
      ranked =
        findings
        |> Enum.map(&prioritize/1)
        |> Enum.sort_by(fn finding ->
          {-finding.severity_band, -finding.priority_score, finding.due_in_days,
           finding.finding_hash}
        end)

      {:ok,
       %{
         findings: ranked,
         finding_count: length(ranked),
         incomplete_count: Enum.count(ranked, & &1.incompletely_assessed),
         overdue_count: Enum.count(ranked, & &1.overdue),
         roadmap: Enum.filter(ranked, &(&1.status in [:open, :remediating, :reopened]))
       }}
    end
  end

  def prioritize_findings(_request), do: {:error, :invalid_request}

  def accepted_risk(%{} = request) do
    with {:ok, owner} <- hash(request, :owner_hash),
         {:ok, approver} <- hash(request, :approver_hash),
         {:ok, rationale} <- hash(request, :rationale_hash),
         {:ok, expires_in_days} <- integer(request, :expires_in_days) do
      gaps =
        []
        |> add_if(owner == approver, :owner_self_approved)
        |> add_if(expires_in_days <= 0, :acceptance_expired)
        |> add_if(not flag(request, :management_approved, false), :management_approval_missing)
        |> add_if(not flag(request, :review_scheduled, false), :review_unscheduled)

      {:ok,
       %{
         accepted: gaps == [],
         governance_exception: gaps != [],
         owner_hash: owner,
         approver_hash: approver,
         rationale_hash: rationale,
         expires_in_days: expires_in_days,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def accepted_risk(_request), do: {:error, :invalid_request}

  def audit_plan(%{} = request) do
    with {:ok, kinds} <- atom_subset(request, :audit_kinds, @audit_kinds),
         {:ok, auditor} <- hash(request, :auditor_hash),
         {:ok, operator} <- hash(request, :operator_hash),
         {:ok, checklist_version} <- count(request, :checklist_version),
         {:ok, months_since_audit} <- count(request, :months_since_audit),
         {:ok, interval_months} <- positive_count(request, :interval_months) do
      gaps =
        []
        |> add_if(:internal not in kinds, :internal_audit_missing)
        |> add_if(:external not in kinds, :external_audit_missing)
        |> add_if(auditor == operator, :auditor_conflict_of_interest)
        |> add_if(checklist_version == 0, :checklist_unversioned)
        |> add_if(months_since_audit > interval_months, :audit_overdue)
        |> add_if(not flag(request, :logs_reviewed, false), :logs_not_reviewed)
        |> add_if(not flag(request, :logs_time_synchronized, false), :logs_not_synchronized)
        |> add_if(not flag(request, :logs_tamper_protected, false), :logs_not_protected)
        |> add_if(not flag(request, :logs_retained, false), :logs_not_retained)
        |> add_if(
          flag(request, :major_change, false) and
            not flag(request, :change_audit_scheduled, false),
          :major_change_audit_missing
        )
        |> add_if(
          flag(request, :incident_occurred, false) and
            not flag(request, :incident_audit_scheduled, false),
          :incident_audit_missing
        )
        |> add_if(
          flag(request, :unannounced, false) and
            not flag(request, :unannounced_authorized, false),
          :unannounced_audit_unauthorized
        )
        |> add_if(not flag(request, :prior_results_preserved, false), :trend_history_missing)

      {:ok,
       %{
         ready: gaps == [],
         audit_kinds: kinds,
         independent: auditor != operator,
         checklist_version: checklist_version,
         due_care_evidence: gaps == [],
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def audit_plan(_request), do: {:error, :invalid_request}

  def process_linkage(%{} = request) do
    with {:ok, finding} <- hash(request, :finding_hash),
         {:ok, control} <- hash(request, :control_hash),
         {:ok, owner} <- hash(request, :owner_hash) do
      newly_disclosed = flag(request, :newly_disclosed, false)
      accepted = flag(request, :formally_accepted, false)

      gaps =
        []
        |> add_if(not flag(request, :expected_control_defined, false), :expected_control_missing)
        |> add_if(
          not flag(request, :failure_mode_recorded, false) and not newly_disclosed and
            not accepted,
          :failure_mode_missing
        )
        |> add_if(
          not flag(request, :root_cause_recorded, false) and not newly_disclosed and
            not accepted,
          :root_cause_missing
        )
        |> add_if(not flag(request, :remediation_defined, false), :remediation_missing)
        |> add_if(not flag(request, :verification_defined, false), :verification_missing)

      {:ok,
       %{
         linked: gaps == [],
         finding_hash: finding,
         control_hash: control,
         owner_hash: owner,
         process_failure_forced: false,
         repeat_tracking_by_control: true,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def process_linkage(_request), do: {:error, :invalid_request}

  def test_authorization(%{} = request) do
    with {:ok, test_type} <- kind(request, :test_type, @test_types),
         {:ok, method} <- kind(request, :scan_method, @scan_methods),
         {:ok, intrusiveness} <- score(request, :intrusiveness) do
      gaps =
        []
        |> add_if(not flag(request, :authorized, false), :authorization_missing)
        |> add_if(not flag(request, :scope_defined, false), :scope_undefined)
        |> add_if(not flag(request, :rules_defined, false), :rules_undefined)
        |> add_if(not flag(request, :stop_conditions_defined, false), :stop_conditions_missing)
        |> add_if(not flag(request, :data_handling_defined, false), :data_handling_undefined)
        |> add_if(not flag(request, :escalation_contact_defined, false), :escalation_missing)
        |> add_if(
          intrusiveness >= 4 and not flag(request, :maintenance_window, false),
          :maintenance_window_missing
        )
        |> add_if(
          intrusiveness >= 4 and not flag(request, :fragile_systems_excluded, false),
          :fragile_systems_not_excluded
        )
        |> add_if(
          intrusiveness >= 3 and not flag(request, :rate_limited, false),
          :rate_limit_missing
        )
        |> add_if(
          intrusiveness >= 3 and not flag(request, :automatic_stop, false),
          :automatic_stop_missing
        )
        |> add_if(
          test_type == :password_assessment and flag(request, :raw_passwords_collected, false),
          :raw_password_collection_forbidden
        )
        |> add_if(
          test_type == :vulnerability_assessment and method == :exploitation,
          :exploitation_outside_assessment_scope
        )

      {:ok,
       %{
         authorized_to_run: gaps == [],
         test_type: test_type,
         scan_method: method,
         intrusiveness: intrusiveness,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def test_authorization(_request), do: {:error, :invalid_request}

  def attack_surface(%{} = request) do
    with {:ok, services} <- count(request, :listening_service_count),
         {:ok, unnecessary} <- count(request, :unnecessary_service_count),
         {:ok, external} <- count(request, :externally_exposed_service_count),
         {:ok, client_apps} <- atom_subset(request, :client_applications, @client_applications),
         {:ok, unpatched_clients} <- count(request, :unpatched_client_count),
         {:ok, drift} <- count(request, :baseline_drift_count) do
      gaps =
        []
        |> add_if(unnecessary > 0, :unnecessary_services_present)
        |> add_if(drift > 0, :baseline_drift_present)
        |> add_if(unpatched_clients > 0, :unpatched_client_applications)
        |> add_if(
          not flag(request, :inbound_firewall_validated, false),
          :inbound_filter_unvalidated
        )
        |> add_if(
          not flag(request, :outbound_firewall_validated, false),
          :outbound_filter_unvalidated
        )
        |> add_if(
          not flag(request, :endpoint_services_inventoried, false),
          :endpoint_services_missing
        )
        |> add_if(
          not flag(request, :client_patch_coverage_measured, false),
          :client_coverage_unmeasured
        )
        |> add_if(not flag(request, :unused_plugins_removed, false), :unused_plugins_present)
        |> add_if(
          not flag(request, :active_content_restricted, false),
          :active_content_unrestricted
        )

      score =
        min(
          100,
          services * 2 + unnecessary * 8 + external * 5 + length(client_apps) * 3 +
            unpatched_clients * 6 + drift * 7
        )

      {:ok,
       %{
         exposure_score: score,
         listening_service_count: services,
         externally_exposed_service_count: external,
         client_application_kinds: client_apps,
         server_surface_bounded: unnecessary == 0 and drift == 0,
         client_surface_controlled: unpatched_clients == 0,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def attack_surface(_request), do: {:error, :invalid_request}

  def reconnaissance_exposure(%{} = request) do
    with {:ok, sources} <- atom_subset(request, :exposed_sources, @recon_sources) do
      sensitive = [:network_addresses, :email_addresses, :username_patterns, :job_postings]
      sensitive_count = Enum.count(sources, &(&1 in sensitive))

      {:ok,
       %{
         exposed_sources: sources,
         exposed_source_count: length(sources),
         sensitive_source_count: sensitive_count,
         exposure_score: min(100, length(sources) * 7 + sensitive_count * 8),
         review_required: sources != [],
         technology_details_should_be_reduced: :job_postings in sources,
         feeds_enumeration: sources != []
       }}
    end
  end

  def reconnaissance_exposure(_request), do: {:error, :invalid_request}

  def host_discovery(%{} = request) do
    with {:ok, method} <- kind(request, :method, @discovery_methods) do
      responded = flag(request, :responded, false)
      same_l2 = flag(request, :same_layer2, false)
      icmp_filtered = flag(request, :icmp_filtered, false)

      limitations =
        []
        |> add_if(method == :arp and not same_l2, :arp_does_not_cross_routed_boundary)
        |> add_if(
          method in [:icmp_echo, :icmp_timestamp, :icmp_netmask] and icmp_filtered,
          :icmp_may_be_filtered
        )
        |> add_if(method == :passive_traffic, :passive_depends_on_observed_traffic)
        |> add_if(method == :udp_probe, :udp_silence_is_ambiguous)

      live =
        cond do
          method == :arp and not same_l2 -> :unknown
          responded -> :live
          method == :passive_traffic -> :unknown
          true -> :unknown
        end

      {:ok,
       %{
         method: method,
         host_state: live,
         response_proves_live: responded and not (method == :arp and not same_l2),
         absence_proves_dead: false,
         limitations: Enum.reverse(limitations),
         alternate_methods: @discovery_methods -- [method]
       }}
    end
  end

  def host_discovery(_request), do: {:error, :invalid_request}

  def port_classification(%{} = request) do
    with {:ok, protocol} <- kind(request, :protocol, @protocols),
         {:ok, port} <- port(request) do
      response = Map.get(request, :response, :none)
      filtered = flag(request, :filtering_evidence, false)
      well_known = port < 1_024

      {state, confidence} =
        case {protocol, response} do
          {:tcp, :syn_ack} -> {:open, 95}
          {:tcp, :reset} -> {:closed, 90}
          {:tcp, :icmp_unreachable} -> {:filtered, 80}
          {:tcp, :none} -> if(filtered, do: {:filtered, 70}, else: {:open_or_filtered, 45})
          {:udp, :service_response} -> {:open, 90}
          {:udp, :icmp_port_unreachable} -> {:closed, 85}
          {:udp, :icmp_other_unreachable} -> {:filtered, 75}
          {:udp, :none} -> {:open_or_filtered, if(well_known, do: 40, else: 25)}
          _other -> {:unknown, 0}
        end

      {:ok,
       %{
         protocol: protocol,
         port: port,
         state: state,
         confidence_percent: confidence,
         forced_binary_state: false,
         payload_sensitive: protocol == :udp,
         direction_dependent_possible: filtered
       }}
    end
  end

  def port_classification(_request), do: {:error, :invalid_request}

  def fingerprint(%{} = request) do
    with {:ok, active_signals} <- count(request, :active_signal_count),
         {:ok, passive_signals} <- count(request, :passive_signal_count),
         {:ok, conflicts} <- count(request, :conflicting_signal_count) do
      banner_only = flag(request, :banner_only, false)
      backport_possible = flag(request, :backported_fix_possible, false)
      middlebox = flag(request, :nat_proxy_or_load_balancer, false)

      confidence =
        (35 + active_signals * 12 + passive_signals * 8 - conflicts * 15)
        |> max(0)
        |> min(98)
        |> then(fn value -> if banner_only, do: min(value, 55), else: value end)
        |> then(fn value -> if middlebox, do: min(value, 70), else: value end)

      gaps =
        []
        |> add_if(active_signals + passive_signals == 0, :no_fingerprint_signals)
        |> add_if(conflicts > 0, :conflicting_signals)
        |> add_if(banner_only, :banner_may_be_spoofed_or_suppressed)
        |> add_if(backport_possible, :version_may_hide_backported_fix)
        |> add_if(middlebox, :middlebox_may_merge_backends)
        |> add_if(
          passive_signals > 0 and active_signals == 0,
          :passive_result_needs_active_corroboration
        )

      {:ok,
       %{
         confidence_percent: confidence,
         active_signal_count: active_signals,
         passive_signal_count: passive_signals,
         enforcement_ready: confidence >= 85 and conflicts == 0 and not banner_only,
         version_alone_proves_vulnerability: false,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def fingerprint(_request), do: {:error, :invalid_request}

  def vulnerability_assessment(%{} = request) do
    with {:ok, method} <- kind(request, :scan_method, @scan_methods),
         {:ok, in_scope} <- count(request, :in_scope_asset_count),
         {:ok, scanned} <- count(request, :scanned_asset_count),
         {:ok, database_age_days} <- count(request, :database_age_days),
         {:ok, findings} <- count(request, :finding_count),
         {:ok, false_positives} <- count(request, :false_positive_count),
         {:ok, reopened} <- count(request, :reopened_count) do
      gaps =
        []
        |> add_if(scanned < in_scope, :coverage_incomplete)
        |> add_if(database_age_days > @stale_database_days, :vulnerability_data_stale)
        |> add_if(not flag(request, :scope_segmented, false), :scope_not_segmented)
        |> add_if(not flag(request, :exclusions_recorded, false), :exclusions_unrecorded)
        |> add_if(not flag(request, :provenance_recorded, false), :provenance_unrecorded)
        |> add_if(method == :exploitation, :exploitation_outside_assessment_scope)
        |> add_if(
          flag(request, :external_exposure, false) and
            not flag(request, :external_review, false),
          :external_review_missing
        )
        |> add_if(
          flag(request, :independent_review_required, false) and
            not flag(request, :independent_review, false),
          :independent_review_missing
        )

      {:ok,
       %{
         coverage_percent: percent(scanned, in_scope),
         scan_method: method,
         method_risk: method_risk(method),
         finding_count: findings,
         false_positive_percent: percent(false_positives, findings),
         reopened_count: reopened,
         clean_result_proves_secure: false,
         proves_exploitability: method == :exploitation,
         business_impact_proven: false,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def vulnerability_assessment(_request), do: {:error, :invalid_request}

  def finding_closure(%{} = request) do
    with {:ok, status} <- kind(request, :status, @finding_statuses),
         {:ok, evidence} <- kind(request, :evidence_state, @evidence_states) do
      gaps =
        []
        |> add_if(status == :remediated and not flag(request, :retested, false), :retest_missing)
        |> add_if(
          status == :remediated and not flag(request, :retest_passed, false),
          :retest_not_passed
        )
        |> add_if(not flag(request, :owner_assigned, false), :owner_unassigned)
        |> add_if(not flag(request, :due_date_assigned, false), :due_date_missing)
        |> add_if(
          flag(request, :duplicate_sources, false) and
            not flag(request, :duplicates_linked, false),
          :duplicates_unlinked
        )
        |> add_if(
          evidence == :inferred_vulnerable and flag(request, :treated_as_proven, false),
          :inference_treated_as_proof
        )
        |> add_if(
          evidence == :exploited and flag(request, :assessment_only_scope, false),
          :exploitation_outside_assessment_scope
        )

      {:ok,
       %{
         closable: status == :remediated and gaps == [],
         status: status,
         evidence_state: evidence,
         validation_separate_from_severity: true,
         owner_assertion_alone_closes: false,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def finding_closure(_request), do: {:error, :invalid_request}

  def exploitation_sequence(%{} = request) do
    with {:ok, observed} <-
           atom_subset(request, :observed_stages, [
             :reconnaissance,
             :enumeration,
             :port_scanning,
             :fingerprinting,
             :vulnerability_identification,
             :exploitation,
             :post_exploitation
           ]) do
      {:ok,
       %{
         observed_stages: observed,
         sequence_mandatory: false,
         direct_exploitation_possible: true,
         detection_must_cover_direct_exploitation: true,
         absence_of_scanning_proves_safety: false
       }}
    end
  end

  def exploitation_sequence(_request), do: {:error, :invalid_request}

  def penetration_engagement(%{} = request) do
    with {:ok, scopes} <- atom_subset(request, :scopes, @penetration_scopes),
         {:ok, perspective} <- kind(request, :perspective, [:external, :internal]),
         {:ok, permission} <- hash(request, :permission_hash),
         {:ok, contract} <- hash(request, :contract_hash),
         {:ok, tester_skill} <- score(request, :tester_skill),
         {:ok, timebox_hours} <- positive_count(request, :timebox_hours),
         {:ok, in_scope} <- count(request, :in_scope_asset_count),
         {:ok, tested} <- count(request, :tested_asset_count) do
      gaps =
        []
        |> add_if(scopes == [], :scope_categories_missing)
        |> add_if(
          not flag(request, :legal_review_tester_side, false),
          :tester_legal_review_missing
        )
        |> add_if(
          not flag(request, :legal_review_client_side, false),
          :client_legal_review_missing
        )
        |> add_if(not flag(request, :rules_of_engagement_defined, false), :rules_undefined)
        |> add_if(not flag(request, :window_defined, false), :window_undefined)
        |> add_if(not flag(request, :stop_conditions_defined, false), :stop_conditions_missing)
        |> add_if(not flag(request, :data_handling_defined, false), :data_handling_undefined)
        |> add_if(not flag(request, :escalation_contact_defined, false), :escalation_missing)
        |> add_if(tester_skill < 3, :tester_skill_unproven)
        |> add_if(tested < in_scope, :coverage_incomplete)
        |> add_if(tested > in_scope, :tested_outside_scope)
        |> add_if(
          perspective == :external and not flag(request, :perimeter_in_scope, false),
          :perimeter_out_of_scope
        )
        |> add_if(
          :social_engineering in scopes and
            not flag(request, :human_subject_safeguards_defined, false),
          :human_subject_safeguards_missing
        )
        |> add_if(
          :physical_access in scopes and not flag(request, :physical_safety_defined, false),
          :physical_safety_undefined
        )

      {:ok,
       %{
         ready_to_run: gaps == [],
         scopes: scopes,
         perspective: perspective,
         permission_hash: permission,
         contract_hash: contract,
         phases: @penetration_phases,
         coverage_percent: percent(tested, in_scope),
         out_of_scope_asset_count: max(tested - in_scope, 0),
         timebox_hours: timebox_hours,
         business_process_first: true,
         narrower_than_full_assessment: true,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def penetration_engagement(_request), do: {:error, :invalid_request}

  def adversary_emulation_plan(%{} = request) do
    with {:ok, mode} <- kind(request, :mode, @assessment_modes),
         {:ok, authorization} <- hash(request, :authorization_hash),
         {:ok, profile} <- hash(request, :adversary_profile_hash),
         {:ok, techniques} <- positive_count(request, :technique_count),
         {:ok, planned} <- count(request, :planned_technique_count),
         {:ok, objectives} <- count(request, :objective_count),
         {:ok, triggers} <- atom_subset(request, :triggers, @emulation_triggers),
         {:ok, roles} <- atom_subset(request, :assigned_roles, @exercise_roles),
         true <- planned <= techniques do
      emulation = mode in [:red_team, :adversary_emulation]

      gaps =
        []
        |> add_if(not flag(request, :intelligence_led, false), :intelligence_basis_missing)
        |> add_if(
          not flag(request, :target_organization_understood, false),
          :target_context_missing
        )
        |> add_if(not flag(request, :adversary_identified, false), :adversary_unidentified)
        |> add_if(not flag(request, :evidence_based, false), :evidence_basis_missing)
        |> add_if(not flag(request, :ttps_extracted, false), :ttps_not_extracted)
        |> add_if(not flag(request, :techniques_mapped, false), :techniques_unmapped)
        |> add_if(not flag(request, :profile_disseminated, false), :profile_not_disseminated)
        |> add_if(objectives == 0, :objectives_missing)
        |> add_if(not flag(request, :objectives_measurable, false), :objectives_unmeasurable)
        |> add_if(not flag(request, :scope_defined, false), :scope_undefined)
        |> add_if(not flag(request, :rules_of_engagement_defined, false), :rules_undefined)
        |> add_if(not flag(request, :white_cell_defined, false), :white_cell_missing)
        |> add_if(not flag(request, :stop_conditions_defined, false), :stop_conditions_missing)
        |> add_if(not flag(request, :escalation_defined, false), :escalation_missing)
        |> add_if(
          not flag(request, :real_incident_handling_defined, false),
          :real_incident_handling_missing
        )
        |> add_if(
          not flag(request, :infrastructure_validated, false),
          :infrastructure_unvalidated
        )
        |> add_if(not flag(request, :closeout_defined, false), :closeout_undefined)
        |> add_if(triggers == [], :trigger_missing)
        |> add_if(not flag(request, :trigger_evidence_recorded, false), :trigger_evidence_missing)
        |> add_if(
          not flag(request, :governance_decision_recorded, false),
          :governance_decision_missing
        )
        |> add_if(not flag(request, :trusted_agents_defined, false), :trusted_agents_missing)
        |> add_if(
          not flag(request, :trusted_agent_updates_defined, false),
          :trusted_agent_updates_undefined
        )
        |> add_if(@exercise_roles -- roles != [], :roles_unassigned)
        |> add_if(not flag(request, :coordinator_impartial, false), :coordinator_not_impartial)
        |> add_if(
          not flag(request, :rules_binding_all_parties, false),
          :rules_not_binding_all_parties
        )
        |> add_if(
          not flag(request, :communication_limits_defined, false),
          :communication_limits_undefined
        )
        |> add_if(not flag(request, :oversight_group_defined, false), :oversight_group_missing)
        |> add_if(
          not flag(request, :backups_recovery_tested, false),
          :recovery_untested
        )
        |> add_if(
          not flag(request, :external_notification_hold_defined, false),
          :external_notification_hold_missing
        )
        |> add_if(
          :regulatory_requirement in triggers and
            not flag(request, :regulatory_basis_defined, false),
          :regulatory_basis_missing
        )
        |> add_if(
          :people_process_technology_change in triggers and
            not flag(request, :change_scope_defined, false),
          :change_scope_undefined
        )
        |> add_if(
          :improvement_validation in triggers and
            not flag(request, :prior_finding_linked, false),
          :prior_finding_unlinked
        )
        |> add_if(
          not flag(request, :communication_plan_defined, false),
          :communication_plan_missing
        )
        |> add_if(
          not flag(request, :pre_exercise_briefing_defined, false),
          :pre_exercise_briefing_missing
        )
        |> add_if(not flag(request, :daily_sync_defined, false), :daily_sync_missing)
        |> add_if(
          not flag(request, :daily_situation_report_defined, false),
          :daily_situation_report_missing
        )
        |> add_if(
          not flag(request, :post_exercise_notice_defined, false),
          :post_exercise_notice_missing
        )
        |> add_if(
          not flag(request, :defender_normal_process_defined, false),
          :defender_normal_process_missing
        )
        |> add_if(
          not flag(request, :deconfliction_process_defined, false),
          :deconfliction_process_missing
        )
        |> add_if(
          not flag(request, :deconfliction_ledger_defined, false),
          :deconfliction_ledger_missing
        )
        |> add_if(
          not flag(request, :deconfliction_training_completed, false),
          :deconfliction_training_incomplete
        )
        |> add_if(
          not flag(request, :deconfliction_query_limits_defined, false),
          :deconfliction_query_limits_missing
        )
        |> add_if(
          not flag(request, :pause_on_real_incident_defined, false),
          :pause_on_real_incident_missing
        )
        |> add_if(
          not flag(request, :blocked_technique_policy_defined, false),
          :blocked_technique_policy_missing
        )
        |> add_if(
          not flag(request, :notification_inject_policy_defined, false),
          :notification_inject_policy_missing
        )
        |> add_if(
          not flag(request, :infrastructure_baseline_defined, false),
          :infrastructure_baseline_missing
        )
        |> add_if(
          not flag(request, :infrastructure_reputation_checked, false),
          :infrastructure_reputation_unchecked
        )
        |> add_if(
          not flag(request, :infrastructure_single_use, false),
          :infrastructure_reuse_risk
        )
        |> add_if(
          not flag(request, :provider_permission_verified, false),
          :provider_permission_unverified
        )
        |> add_if(not flag(request, :cloud_trust_not_inherited, false), :cloud_trust_inherited)
        |> add_if(
          not flag(request, :infrastructure_redundancy_planned, false),
          :infrastructure_redundancy_missing
        )
        |> add_if(
          not flag(request, :domain_categories_checked, false),
          :domain_categories_unchecked
        )
        |> add_if(
          not flag(request, :tls_certificates_all_domains, false),
          :tls_coverage_incomplete
        )
        |> add_if(
          not flag(request, :backend_isolated_behind_redirector, false),
          :backend_directly_exposed
        )
        |> add_if(
          not flag(request, :admin_interfaces_restricted, false),
          :admin_interfaces_unrestricted
        )
        |> add_if(
          not flag(request, :callback_cadence_declared, false),
          :callback_cadence_undeclared
        )
        |> add_if(
          not flag(request, :callback_jitter_declared, false),
          :callback_jitter_undeclared
        )
        |> add_if(
          not flag(request, :host_consistency_checked, false),
          :host_consistency_unchecked
        )
        |> add_if(not flag(request, :passive_recon_defined, false), :passive_recon_undefined)
        |> add_if(
          not flag(request, :active_recon_authorized, false),
          :active_recon_unauthorized
        )
        |> add_if(
          not flag(request, :credential_exposure_checked_hash_only, false),
          :credential_exposure_unchecked
        )
        |> add_if(
          not flag(request, :human_targeting_safeguards_defined, false),
          :human_targeting_safeguards_missing
        )
        |> add_if(
          not flag(request, :social_engineering_mode_declared, false),
          :social_engineering_mode_undeclared
        )
        |> add_if(
          not flag(request, :recipient_token_hash_only, false),
          :recipient_identity_exposed
        )
        |> add_if(not flag(request, :report_rate_measured, false), :report_rate_unmeasured)
        |> add_if(
          not flag(request, :sophistication_tier_declared, false),
          :sophistication_tier_undeclared
        )
        |> add_if(
          not flag(request, :expected_indicators_declared, false),
          :expected_indicators_undeclared
        )
        |> add_if(
          not flag(request, :native_interpreter_chain_monitored, false),
          :native_interpreter_chain_unmonitored
        )
        |> add_if(
          not flag(request, :execution_policy_not_sole_control, false),
          :execution_policy_sole_control
        )
        |> add_if(
          not flag(request, :beacon_periodicity_monitored, false),
          :beacon_periodicity_unmonitored
        )
        |> add_if(
          not flag(request, :session_lifecycle_tracked, false),
          :session_lifecycle_untracked
        )
        |> add_if(
          not flag(request, :capability_categories_classified, false),
          :capability_categories_unclassified
        )
        |> add_if(
          not flag(request, :simulated_exfiltration_separated, false),
          :simulated_exfiltration_mixed
        )
        |> add_if(
          not flag(request, :download_execution_separated, false),
          :download_execution_mixed
        )
        |> add_if(
          not flag(request, :link_destination_verified, false),
          :link_destination_unverified
        )
        |> add_if(
          not flag(request, :removable_media_denied_by_default, false),
          :removable_media_allowed
        )
        |> add_if(
          not flag(request, :device_class_change_alerted, false),
          :device_class_change_silent
        )
        |> add_if(
          not flag(request, :unknown_media_inspected_isolated, false),
          :unknown_media_uninspected
        )
        |> add_if(
          not flag(request, :ioc_registry_typed_hash_only, false),
          :ioc_registry_untyped
        )
        |> add_if(
          not flag(request, :blue_outcome_recorded, false),
          :blue_outcome_unrecorded
        )
        |> add_if(
          not flag(request, :initial_access_vectors_declared, false),
          :initial_access_vectors_undeclared
        )
        |> add_if(
          not flag(request, :initial_access_detection_mapped, false),
          :initial_access_detection_unmapped
        )
        |> add_if(
          not flag(request, :exploitation_justified_as_means, false),
          :exploitation_unjustified
        )
        |> add_if(
          not flag(request, :crash_risk_assessed, false),
          :crash_risk_unassessed
        )
        |> add_if(
          not flag(request, :instability_monitoring_defined, false),
          :instability_monitoring_undefined
        )
        |> add_if(
          not flag(request, :external_exposure_inventoried, false),
          :external_exposure_uninventoried
        )
        |> add_if(
          not flag(request, :web_upload_execution_blocked, false),
          :web_upload_execution_allowed
        )
        |> add_if(
          not flag(request, :web_root_integrity_monitored, false),
          :web_root_integrity_unmonitored
        )
        |> add_if(
          not flag(request, :authentication_throttling_defined, false),
          :authentication_throttling_undefined
        )
        |> add_if(
          not flag(request, :common_passwords_blocked, false),
          :common_passwords_allowed
        )
        |> add_if(
          not flag(request, :distributed_auth_failures_detected, false),
          :distributed_auth_failures_undetected
        )
        |> add_if(
          not flag(request, :discovery_categories_mapped, false),
          :discovery_categories_unmapped
        )
        |> add_if(
          not flag(request, :native_tool_context_monitored, false),
          :native_tool_context_unmonitored
        )
        |> add_if(
          not flag(request, :deception_assets_isolated, false),
          :deception_assets_unisolated
        )
        |> add_if(
          not flag(request, :account_discovery_monitored, false),
          :account_discovery_unmonitored
        )
        |> add_if(
          not flag(request, :process_service_baseline_defined, false),
          :process_service_baseline_undefined
        )
        |> add_if(
          not flag(request, :security_controls_inventory_current, false),
          :security_controls_inventory_stale
        )
        |> add_if(
          not flag(request, :network_enumeration_monitored, false),
          :network_enumeration_unmonitored
        )
        |> add_if(
          not flag(request, :directory_privilege_queries_monitored, false),
          :directory_privilege_queries_unmonitored
        )
        |> add_if(
          not flag(request, :legacy_remote_management_restricted, false),
          :legacy_remote_management_unrestricted
        )
        |> add_if(
          not flag(request, :remote_management_changes_monitored, false),
          :remote_management_changes_unmonitored
        )
        |> add_if(
          not flag(request, :script_discovery_telemetry_collected, false),
          :script_discovery_telemetry_missing
        )
        |> add_if(
          not flag(request, :privilege_paths_mapped, false),
          :privilege_paths_unmapped
        )
        |> add_if(
          not flag(request, :local_admin_rights_inventoried, false),
          :local_admin_rights_uninventoried
        )
        |> add_if(
          not flag(request, :active_session_exposure_reviewed, false),
          :active_session_exposure_unreviewed
        )
        |> add_if(
          not flag(request, :nested_group_membership_reviewed, false),
          :nested_group_membership_unreviewed
        )
        |> add_if(
          not flag(request, :domain_trust_enumeration_monitored, false),
          :domain_trust_enumeration_unmonitored
        )
        |> add_if(
          not flag(request, :privilege_escalation_detection_defined, false),
          :privilege_escalation_detection_undefined
        )
        |> add_if(
          not flag(request, :privilege_misconfiguration_audit_scheduled, false),
          :privilege_misconfiguration_audit_unscheduled
        )
        |> add_if(
          not flag(request, :unquoted_privileged_paths_audited, false),
          :unquoted_privileged_paths_unaudited
        )
        |> add_if(
          not flag(request, :privileged_service_permissions_audited, false),
          :privileged_service_permissions_unaudited
        )
        |> add_if(
          not flag(request, :privileged_task_permissions_audited, false),
          :privileged_task_permissions_unaudited
        )
        |> add_if(
          not flag(request, :elevation_consent_integrity_monitored, false),
          :elevation_consent_integrity_unmonitored
        )
        |> add_if(
          not flag(request, :auto_elevating_binaries_inventoried, false),
          :auto_elevating_binaries_uninventoried
        )
        |> add_if(
          not flag(request, :persistence_locations_inventoried, false),
          :persistence_locations_uninventoried
        )
        |> add_if(
          not flag(request, :autostart_baseline_defined, false),
          :autostart_baseline_undefined
        )
        |> add_if(
          not flag(request, :service_creation_monitored, false),
          :service_creation_unmonitored
        )
        |> add_if(
          not flag(request, :scheduled_task_creation_monitored, false),
          :scheduled_task_creation_unmonitored
        )
        |> add_if(
          not flag(request, :run_key_changes_monitored, false),
          :run_key_changes_unmonitored
        )
        |> add_if(
          not flag(request, :startup_folder_changes_monitored, false),
          :startup_folder_changes_unmonitored
        )
        |> add_if(
          not flag(request, :wmi_subscription_changes_monitored, false),
          :wmi_subscription_changes_unmonitored
        )
        |> add_if(
          not flag(request, :persistence_changes_alerted, false),
          :persistence_changes_silent
        )
        |> add_if(
          not flag(request, :persistence_removal_verified, false),
          :persistence_removal_unverified
        )
        |> add_if(
          not flag(request, :trusted_binaries_inventoried, false),
          :trusted_binaries_uninventoried
        )
        |> add_if(
          not flag(request, :trusted_binary_execution_monitored, false),
          :trusted_binary_execution_unmonitored
        )
        |> add_if(
          not flag(request, :script_host_execution_monitored, false),
          :script_host_execution_unmonitored
        )
        |> add_if(
          not flag(request, :application_allowlist_enforced, false),
          :application_allowlist_unenforced
        )
        |> add_if(
          not flag(request, :endpoint_telemetry_collected, false),
          :endpoint_telemetry_missing
        )
        |> add_if(
          not flag(request, :alternate_execution_paths_monitored, false),
          :alternate_execution_paths_unmonitored
        )
        |> add_if(
          not flag(request, :compiled_binary_provenance_verified, false),
          :compiled_binary_provenance_unverified
        )
        |> add_if(
          not flag(request, :environment_keyed_execution_detected, false),
          :environment_keyed_execution_undetected
        )
        |> add_if(
          not flag(request, :endpoint_protection_coverage_verified, false),
          :endpoint_protection_coverage_unverified
        )
        |> add_if(
          not flag(request, :internal_mfa_enforced, false),
          :internal_mfa_unenforced
        )
        |> add_if(
          not flag(request, :cleartext_credential_files_scanned, false),
          :cleartext_credential_files_unscanned
        )
        |> add_if(
          not flag(request, :unattended_install_residue_removed, false),
          :unattended_install_residue_present
        )
        |> add_if(
          not flag(request, :input_capture_indicators_monitored, false),
          :input_capture_indicators_unmonitored
        )
        |> add_if(
          not flag(request, :password_vault_access_governed, false),
          :password_vault_access_ungoverned
        )
        |> add_if(
          not flag(request, :privileged_credential_rotation_enforced, false),
          :privileged_credential_rotation_unenforced
        )
        |> add_if(
          not flag(request, :credential_memory_protection_enabled, false),
          :credential_memory_protection_disabled
        )
        |> add_if(
          not flag(request, :directory_replication_monitored, false),
          :directory_replication_unmonitored
        )
        |> add_if(
          not flag(request, :service_account_credentials_hardened, false),
          :service_account_credentials_weak
        )
        |> add_if(
          not flag(request, :cleartext_network_authentication_eliminated, false),
          :cleartext_network_authentication_present
        )
        |> add_if(
          not flag(request, :password_hash_storage_hardened, false),
          :password_hash_storage_weak
        )
        |> add_if(
          not flag(request, :reusable_credential_reuse_monitored, false),
          :reusable_credential_reuse_unmonitored
        )
        |> add_if(
          not flag(request, :local_admin_passwords_unique, false),
          :local_admin_passwords_shared
        )
        |> add_if(
          not flag(request, :admin_tiering_enforced, false),
          :admin_tiering_unenforced
        )
        |> add_if(
          not flag(request, :lateral_movement_paths_mapped, false),
          :lateral_movement_paths_unmapped
        )
        |> add_if(
          not flag(request, :workstation_admin_hops_blocked, false),
          :workstation_admin_hops_allowed
        )
        |> add_if(
          not flag(request, :admin_protocol_baseline_defined, false),
          :admin_protocol_baseline_undefined
        )
        |> add_if(
          not flag(request, :remote_service_creation_monitored, false),
          :remote_service_creation_unmonitored
        )
        |> add_if(
          not flag(request, :smb_signing_required, false),
          :smb_signing_not_required
        )
        |> add_if(
          not flag(request, :legacy_name_resolution_disabled, false),
          :legacy_name_resolution_enabled
        )
        |> add_if(
          not flag(request, :rogue_authentication_servers_detected, false),
          :rogue_authentication_servers_undetected
        )
        |> add_if(
          not flag(request, :directory_fanout_alerted, false),
          :directory_fanout_silent
        )
        |> add_if(
          not flag(request, :collection_access_monitored, false),
          :collection_access_unmonitored
        )
        |> add_if(
          not flag(request, :screen_capture_monitored, false),
          :screen_capture_unmonitored
        )
        |> add_if(
          not flag(request, :staging_and_archiving_monitored, false),
          :staging_and_archiving_unmonitored
        )
        |> add_if(
          not flag(request, :egress_baseline_enforced, false),
          :egress_baseline_unenforced
        )
        |> add_if(
          not flag(request, :objective_impact_simulated_only, false),
          :objective_impact_not_simulated_only
        )
        |> add_if(
          not flag(request, :reveal_audience_limited, false),
          :reveal_audience_unlimited
        )
        |> add_if(
          not flag(request, :action_log_reconciled_to_rules, false),
          :action_log_unreconciled
        )
        |> add_if(
          not flag(request, :missed_actions_reviewed, false),
          :missed_actions_unreviewed
        )
        |> add_if(
          not flag(request, :residual_artifact_sweep_completed, false),
          :residual_artifacts_unswept
        )
        |> add_if(
          not flag(request, :test_artifact_expiry_verified, false),
          :test_artifact_expiry_unverified
        )
        |> add_if(
          not flag(request, :case_outcome_classified, false),
          :case_outcome_unclassified
        )
        |> add_if(
          not flag(request, :case_detection_layer_mapped, false),
          :case_detection_layer_unmapped
        )
        |> add_if(
          not flag(request, :selective_replay_defined, false),
          :selective_replay_undefined
        )
        |> add_if(
          not flag(request, :report_sections_complete, false),
          :report_sections_incomplete
        )
        |> add_if(
          not flag(request, :findings_classified_people_process_technology, false),
          :findings_unclassified
        )
        |> add_if(
          not flag(request, :procedure_coverage_measured, false),
          :procedure_coverage_unmeasured
        )
        |> add_if(
          not flag(request, :historical_trend_tracked, false),
          :historical_trend_untracked
        )
        |> add_if(
          not flag(request, :remediation_owner_accepted, false),
          :remediation_owner_unaccepted
        )
        |> add_if(
          not flag(request, :remediation_milestones_dated, false),
          :remediation_milestones_undated
        )
        |> add_if(
          not flag(request, :closure_retest_required, false),
          :closure_retest_not_required
        )
        |> add_if(
          not flag(request, :temporary_access_removed_verified, false),
          :temporary_access_residue_unverified
        )
        |> add_if(
          not flag(request, :remediation_retest_scope_defined, false),
          :remediation_retest_scope_undefined
        )
        |> add_if(
          not flag(request, :people_process_retest_defined, false),
          :people_process_retest_undefined
        )
        |> add_if(
          not flag(request, :retest_cases_mapped_to_techniques, false),
          :retest_cases_unmapped
        )
        |> add_if(
          not flag(request, :continuous_simulation_cadence_defined, false),
          :continuous_simulation_cadence_undefined
        )
        |> add_if(
          not flag(request, :endpoint_detection_retested, false),
          :endpoint_detection_untested
        )
        |> add_if(
          not flag(request, :network_detection_retested, false),
          :network_detection_untested
        )
        |> add_if(
          not flag(request, :monitoring_response_validated, false),
          :monitoring_response_unvalidated
        )
        |> add_if(
          not flag(request, :technique_tests_decomposed, false),
          :technique_tests_not_decomposed
        )
        |> add_if(
          not flag(request, :detection_blind_spots_recorded, false),
          :detection_blind_spots_unrecorded
        )
        |> add_if(
          not flag(request, :simulation_safety_bounds_defined, false),
          :simulation_safety_bounds_undefined
        )
        |> add_if(
          not flag(request, :simulation_scenario_catalog_reviewed, false),
          :simulation_scenario_catalog_unreviewed
        )
        |> add_if(
          not flag(request, :simulation_deployment_model_declared, false),
          :simulation_deployment_model_undeclared
        )
        |> add_if(
          not flag(request, :simulation_technical_report_ingestible, false),
          :simulation_technical_report_not_ingestible
        )
        |> add_if(
          not flag(request, :simulation_executive_summary_defined, false),
          :simulation_executive_summary_undefined
        )
        |> add_if(
          not flag(request, :simulation_results_correlated_with_assessment, false),
          :simulation_results_uncorrelated
        )
        |> add_if(
          not flag(request, :index_coverage_mapped, false),
          :index_coverage_unmapped
        )
        |> add_if(
          not flag(request, :index_references_resolved, false),
          :index_references_unresolved
        )
        |> add_if(
          not flag(request, :adversary_sector_geography_matched, false),
          :adversary_sector_geography_unmatched
        )
        |> add_if(
          not flag(request, :adversary_intent_opportunity_capability_scored, false),
          :adversary_intent_opportunity_capability_unscored
        )
        |> add_if(
          not flag(request, :indicator_durability_classified, false),
          :indicator_durability_unclassified
        )
        |> add_if(
          not flag(request, :ttp_levels_decomposed, false),
          :ttp_levels_not_decomposed
        )
        |> add_if(
          not flag(request, :tool_technique_links_mapped, false),
          :tool_technique_links_unmapped
        )
        |> add_if(
          not flag(request, :adversary_profile_phases_structured, false),
          :adversary_profile_phases_unstructured
        )
        |> add_if(
          not flag(request, :attribution_confidence_recorded, false),
          :attribution_confidence_unrecorded
        )
        |> add_if(
          not flag(request, :profile_unknowns_marked, false),
          :profile_unknowns_unmarked
        )
        |> add_if(
          not flag(request, :matrix_coverage_layers_separated, false),
          :matrix_coverage_layers_not_separated
        )
        |> add_if(
          not flag(request, :technique_coverage_scored, false),
          :technique_coverage_unscored
        )
        |> add_if(
          not flag(request, :scenario_categories_numbered, false),
          :scenario_categories_unnumbered
        )
        |> add_if(
          not flag(request, :scenario_phases_ordered, false),
          :scenario_phases_unordered
        )
        |> add_if(
          not flag(request, :scenario_goal_and_intent_defined, false),
          :scenario_goal_and_intent_undefined
        )
        |> add_if(
          not flag(request, :scenario_techniques_sequenced, false),
          :scenario_techniques_unsequenced
        )
        |> add_if(
          not flag(request, :scenario_gaps_reviewed, false),
          :scenario_gaps_unreviewed
        )
        |> add_if(
          not flag(request, :emulation_plan_reviewed, false),
          :emulation_plan_unreviewed
        )
        |> add_if(
          not flag(request, :execution_manual_reviewed, false),
          :execution_manual_unreviewed
        )
        |> add_if(
          not flag(request, :lab_environment_configured, false),
          :lab_environment_unconfigured
        )
        |> add_if(
          not flag(request, :lab_scope_and_rules_acknowledged, false),
          :lab_scope_and_rules_unacknowledged
        )
        |> add_if(
          not flag(request, :lab_network_mode_selected, false),
          :lab_network_mode_unselected
        )
        |> add_if(
          not flag(request, :lab_single_interface_authorized, false),
          :lab_single_interface_unauthorized
        )
        |> add_if(
          not flag(request, :lab_addresses_unique, false),
          :lab_addresses_duplicated
        )
        |> add_if(
          not flag(request, :lab_address_inventory_recorded, false),
          :lab_address_inventory_unrecorded
        )
        |> add_if(
          not flag(request, :lab_connectivity_verified, false),
          :lab_connectivity_unverified
        )
        |> add_if(
          not flag(request, :default_credentials_rotated, false),
          :default_credentials_unrotated
        )
        |> add_if(
          not flag(request, :admin_elevation_reviewed, false),
          :admin_elevation_unreviewed
        )
        |> add_if(
          not flag(request, :remote_access_identity_bound, false),
          :remote_access_identity_unbound
        )
        |> add_if(
          not flag(request, :tunnel_monitoring_interface_bound, false),
          :tunnel_monitoring_interface_unbound
        )
        |> add_if(
          not flag(request, :engagement_scope_defined, false),
          :engagement_scope_undefined
        )
        |> add_if(
          not flag(request, :prohibited_actions_defined, false),
          :prohibited_actions_undefined
        )
        |> add_if(
          not flag(request, :contact_and_comms_defined, false),
          :contact_and_comms_undefined
        )
        |> add_if(
          not flag(request, :public_exposure_reviewed, false),
          :public_exposure_unreviewed
        )
        |> add_if(
          not flag(request, :targeted_message_controls_ready, false),
          :targeted_message_controls_unready
        )
        |> add_if(
          not flag(request, :egress_beacon_detection_ready, false),
          :egress_beacon_detection_unready
        )
        |> add_if(
          not flag(request, :control_tamper_alerting_ready, false),
          :control_tamper_alerting_unready
        )
        |> add_if(
          not flag(request, :isolated_validation_recorded, false),
          :isolated_validation_unrecorded
        )
        |> add_if(
          not flag(request, :callback_tls_profile_reviewed, false),
          :callback_tls_profile_unreviewed
        )
        |> add_if(
          not flag(request, :callback_certificate_anomaly_checked, false),
          :callback_certificate_anomaly_unchecked
        )
        |> add_if(
          not flag(request, :callback_destination_rarity_checked, false),
          :callback_destination_rarity_unchecked
        )
        |> add_if(
          not flag(request, :callback_transport_inventory_recorded, false),
          :callback_transport_inventory_unrecorded
        )
        |> add_if(
          not flag(request, :beacon_interval_statistics_ready, false),
          :beacon_interval_statistics_unready
        )
        |> add_if(
          not flag(request, :beacon_jitter_tolerance_defined, false),
          :beacon_jitter_tolerance_undefined
        )
        |> add_if(
          not flag(request, :callback_expiration_guardrail_checked, false),
          :callback_expiration_guardrail_unchecked
        )
        |> add_if(
          not flag(request, :client_fingerprint_mismatch_checked, false),
          :client_fingerprint_mismatch_unchecked
        )
        |> add_if(
          not flag(request, :encoded_staging_entropy_checked, false),
          :encoded_staging_entropy_unchecked
        )
        |> add_if(
          not flag(request, :encoded_field_bounds_defined, false),
          :encoded_field_bounds_undefined
        )
        |> add_if(
          not flag(request, :stager_container_inventory_recorded, false),
          :stager_container_inventory_unrecorded
        )
        |> add_if(
          not flag(request, :stager_content_mismatch_checked, false),
          :stager_content_mismatch_unchecked
        )
        |> add_if(
          not flag(request, :delivery_chain_correlation_ready, false),
          :delivery_chain_correlation_unready
        )
        |> add_if(
          not flag(request, :process_lineage_evidence_required, false),
          :process_lineage_evidence_not_required
        )
        |> add_if(
          not flag(request, :agent_session_inventory_recorded, false),
          :agent_session_inventory_unrecorded
        )
        |> add_if(
          not flag(request, :agent_session_expiry_defined, false),
          :agent_session_expiry_undefined
        )
        |> add_if(
          not flag(request, :callback_evidence_log_recorded, false),
          :callback_evidence_log_unrecorded
        )
        |> add_if(
          not flag(request, :protection_product_query_monitored, false),
          :protection_product_query_unmonitored
        )
        |> add_if(
          not flag(request, :dns_resolver_configuration_monitored, false),
          :dns_resolver_configuration_unmonitored
        )
        |> add_if(
          not flag(request, :dns_resolver_change_alerted, false),
          :dns_resolver_changes_silent
        )
        |> add_if(
          not flag(request, :process_token_integrity_monitored, false),
          :process_token_integrity_unmonitored
        )
        |> add_if(
          not flag(request, :token_privilege_enumeration_monitored, false),
          :token_privilege_enumeration_unmonitored
        )
        |> add_if(
          not flag(request, :discovery_sequence_correlation_ready, false),
          :discovery_sequence_correlation_unready
        )
        |> add_if(
          not flag(request, :privilege_check_suite_execution_monitored, false),
          :privilege_check_suite_execution_unmonitored
        )
        |> add_if(
          not flag(request, :unexpected_elevation_prompt_alerted, false),
          :unexpected_elevation_prompt_silent
        )
        |> add_if(
          not flag(request, :elevation_prompt_decision_logged, false),
          :elevation_prompt_decision_unlogged
        )
        |> add_if(
          not flag(request, :user_hive_autorun_changes_monitored, false),
          :user_hive_autorun_changes_unmonitored
        )
        |> add_if(
          not flag(request, :machine_hive_autorun_changes_monitored, false),
          :machine_hive_autorun_changes_unmonitored
        )
        |> add_if(
          not flag(request, :scheduled_task_registry_payload_correlated, false),
          :scheduled_task_registry_payload_uncorrelated
        )
        |> add_if(
          not flag(request, :persistence_artifact_presence_verified, false),
          :persistence_artifact_presence_unverified
        )
        |> add_if(
          not flag(request, :technique_pretested_in_isolation, false),
          :technique_not_pretested_in_isolation
        )
        |> add_if(
          not flag(request, :failed_techniques_documented, false),
          :failed_techniques_undocumented
        )
        |> add_if(
          not flag(request, :valid_account_lateral_use_monitored, false),
          :valid_account_lateral_use_unmonitored
        )
        |> add_if(
          not flag(request, :credential_memory_access_alerted, false),
          :credential_memory_access_silent
        )
        |> add_if(
          not flag(request, :pivot_path_session_correlated, false),
          :pivot_path_session_uncorrelated
        )
        |> add_if(
          not flag(request, :agent_last_seen_freshness_checked, false),
          :agent_last_seen_freshness_unchecked
        )
        |> add_if(
          not flag(request, :stale_agent_escalation_defined, false),
          :stale_agent_escalation_undefined
        )
        |> add_if(
          not flag(request, :pivot_relay_listener_monitored, false),
          :pivot_relay_listener_unmonitored
        )
        |> add_if(
          not flag(request, :hash_reuse_lateral_auth_alerted, false),
          :hash_reuse_lateral_auth_silent
        )
        |> add_if(
          not flag(request, :admin_share_access_monitored, false),
          :admin_share_access_unmonitored
        )
        |> add_if(
          not flag(request, :per_host_discovery_repeated, false),
          :per_host_discovery_not_repeated
        )
        |> add_if(
          not flag(request, :timestamped_technique_log_complete, false),
          :timestamped_technique_log_incomplete
        )
        |> add_if(
          not flag(request, :hardening_variance_mapped, false),
          :hardening_variance_unmapped
        )
        |> add_if(
          not flag(request, :privileged_group_path_monitored, false),
          :privileged_group_path_unmonitored
        )
        |> add_if(
          not flag(request, :outbound_port_surface_enumerated, false),
          :outbound_port_surface_unenumerated
        )
        |> add_if(
          not flag(request, :egress_probe_sequence_correlated, false),
          :egress_probe_sequence_uncorrelated
        )
        |> add_if(
          not flag(request, :archive_creation_before_egress_alerted, false),
          :archive_creation_before_egress_silent
        )
        |> add_if(
          not flag(request, :alternative_protocol_egress_monitored, false),
          :alternative_protocol_egress_unmonitored
        )
        |> add_if(
          not flag(request, :clipboard_access_monitored, false),
          :clipboard_access_unmonitored
        )
        |> add_if(
          not flag(request, :long_interval_callback_monitored, false),
          :long_interval_callback_unmonitored
        )
        |> add_if(
          not flag(request, :dormant_agent_inventory_recorded, false),
          :dormant_agent_inventory_unrecorded
        )
        |> add_if(
          not flag(request, :reboot_reactivation_monitored, false),
          :reboot_reactivation_unmonitored
        )
        |> add_if(
          not flag(request, :machine_hive_custom_key_changes_monitored, false),
          :machine_hive_custom_key_changes_unmonitored
        )
        |> add_if(
          not flag(request, :autostart_value_name_masquerade_checked, false),
          :autostart_value_name_masquerade_unchecked
        )
        |> add_if(
          not flag(request, :compromise_topology_recorded, false),
          :compromise_topology_unrecorded
        )
        |> add_if(
          not flag(request, :assessment_record_hierarchy_defined, false),
          :assessment_record_hierarchy_undefined
        )
        |> add_if(
          not flag(request, :detection_outcome_per_case_recorded, false),
          :detection_outcome_per_case_unrecorded
        )
        |> add_if(
          not flag(request, :organization_records_isolated, false),
          :organization_records_not_isolated
        )
        |> add_if(
          not flag(request, :reusable_template_preserved, false),
          :reusable_template_not_preserved
        )
        |> add_if(
          not flag(request, :case_technique_mapped, false),
          :case_technique_unmapped
        )
        |> add_if(
          not flag(request, :case_assets_recorded, false),
          :case_assets_unrecorded
        )
        |> add_if(
          not flag(request, :case_timeline_recorded, false),
          :case_timeline_unrecorded
        )
        |> add_if(
          not flag(request, :expected_detection_layers_recorded, false),
          :expected_detection_layers_unrecorded
        )
        |> add_if(
          not flag(request, :defensive_response_paired, false),
          :defensive_response_unpaired
        )
        |> add_if(
          not flag(request, :detection_time_recorded, false),
          :detection_time_unrecorded
        )
        |> add_if(
          not flag(request, :coverage_heatmap_reviewed, false),
          :coverage_heatmap_unreviewed
        )
        |> add_if(
          not flag(request, :logged_vs_detected_distinguished, false),
          :logged_vs_detected_undistinguished
        )
        |> add_if(
          not flag(request, :historical_risk_trend_tracked, false),
          :historical_risk_trend_untracked
        )
        |> add_if(
          not flag(request, :layer_performance_compared, false),
          :layer_performance_uncompared
        )
        |> add_if(
          not flag(request, :retest_remediation_confirmed, false),
          :retest_remediation_unconfirmed
        )
        |> add_if(
          not flag(request, :case_library_reusable, false),
          :case_library_not_reusable
        )
        |> add_if(planned < techniques, :technique_coverage_incomplete)
        |> add_if(
          mode == :purple_team and not flag(request, :defenders_aware, false),
          :purple_team_defenders_unaware
        )
        |> add_if(
          emulation and flag(request, :defenders_aware, false),
          :emulation_defenders_aware
        )

      {:ok,
       %{
         ready_to_run: gaps == [],
         mode: mode,
         authorization_hash: authorization,
         adversary_profile_hash: profile,
         phases: @emulation_phases,
         objective_count: objectives,
         triggers: triggers,
         assigned_roles: roles,
         planning_complete:
           not Enum.any?(
             [
               :trigger_missing,
               :trigger_evidence_missing,
               :governance_decision_missing,
               :trusted_agents_missing,
               :trusted_agent_updates_undefined,
               :roles_unassigned,
               :coordinator_not_impartial,
               :rules_not_binding_all_parties,
               :communication_limits_undefined,
               :oversight_group_missing,
               :recovery_untested,
               :external_notification_hold_missing,
               :regulatory_basis_missing,
               :change_scope_undefined,
               :prior_finding_unlinked
             ],
             &(&1 in gaps)
           ),
         communication_ready:
           not Enum.any?(
             [
               :communication_plan_missing,
               :pre_exercise_briefing_missing,
               :daily_sync_missing,
               :daily_situation_report_missing,
               :post_exercise_notice_missing,
               :defender_normal_process_missing
             ],
             &(&1 in gaps)
           ),
         deconfliction_ready:
           not Enum.any?(
             [
               :deconfliction_process_missing,
               :deconfliction_ledger_missing,
               :deconfliction_training_incomplete,
               :deconfliction_query_limits_missing,
               :pause_on_real_incident_missing,
               :blocked_technique_policy_missing,
               :notification_inject_policy_missing
             ],
             &(&1 in gaps)
           ),
         infrastructure_ready:
           not Enum.any?(
             [
               :infrastructure_unvalidated,
               :infrastructure_baseline_missing,
               :infrastructure_reputation_unchecked,
               :infrastructure_reuse_risk,
               :provider_permission_unverified,
               :cloud_trust_inherited,
               :infrastructure_redundancy_missing,
               :domain_categories_unchecked,
               :tls_coverage_incomplete,
               :backend_directly_exposed,
               :admin_interfaces_unrestricted,
               :callback_cadence_undeclared,
               :callback_jitter_undeclared,
               :host_consistency_unchecked
             ],
             &(&1 in gaps)
           ),
         execution_recon_ready:
           not Enum.any?(
             [
               :passive_recon_undefined,
               :active_recon_unauthorized,
               :credential_exposure_unchecked,
               :human_targeting_safeguards_missing
             ],
             &(&1 in gaps)
           ),
         social_engineering_ready:
           not Enum.any?(
             [
               :social_engineering_mode_undeclared,
               :recipient_identity_exposed,
               :report_rate_unmeasured,
               :sophistication_tier_undeclared,
               :expected_indicators_undeclared
             ],
             &(&1 in gaps)
           ),
         delivery_chain_ready:
           not Enum.any?(
             [
               :native_interpreter_chain_unmonitored,
               :execution_policy_sole_control,
               :beacon_periodicity_unmonitored,
               :session_lifecycle_untracked,
               :capability_categories_unclassified,
               :simulated_exfiltration_mixed
             ],
             &(&1 in gaps)
           ),
         delivery_vector_ready:
           not Enum.any?(
             [
               :download_execution_mixed,
               :link_destination_unverified,
               :removable_media_allowed,
               :device_class_change_silent,
               :unknown_media_uninspected,
               :ioc_registry_untyped,
               :blue_outcome_unrecorded
             ],
             &(&1 in gaps)
           ),
         initial_access_ready:
           not Enum.any?(
             [
               :initial_access_vectors_undeclared,
               :initial_access_detection_unmapped,
               :exploitation_unjustified,
               :crash_risk_unassessed,
               :instability_monitoring_undefined,
               :external_exposure_uninventoried
             ],
             &(&1 in gaps)
           ),
         propagation_discovery_ready:
           not Enum.any?(
             [
               :web_upload_execution_allowed,
               :web_root_integrity_unmonitored,
               :authentication_throttling_undefined,
               :common_passwords_allowed,
               :distributed_auth_failures_undetected,
               :discovery_categories_unmapped,
               :native_tool_context_unmonitored,
               :deception_assets_unisolated,
               :account_discovery_unmonitored,
               :process_service_baseline_undefined,
               :security_controls_inventory_stale,
               :network_enumeration_unmonitored,
               :directory_privilege_queries_unmonitored,
               :legacy_remote_management_unrestricted
             ],
             &(&1 in gaps)
           ),
         privilege_escalation_ready:
           not Enum.any?(
             [
               :remote_management_changes_unmonitored,
               :script_discovery_telemetry_missing,
               :privilege_paths_unmapped,
               :local_admin_rights_uninventoried,
               :active_session_exposure_unreviewed,
               :nested_group_membership_unreviewed,
               :domain_trust_enumeration_unmonitored,
               :privilege_escalation_detection_undefined,
               :privilege_misconfiguration_audit_unscheduled,
               :unquoted_privileged_paths_unaudited,
               :privileged_service_permissions_unaudited,
               :privileged_task_permissions_unaudited,
               :elevation_consent_integrity_unmonitored,
               :auto_elevating_binaries_uninventoried
             ],
             &(&1 in gaps)
           ),
         persistence_trusted_binary_ready:
           not Enum.any?(
             [
               :persistence_locations_uninventoried,
               :autostart_baseline_undefined,
               :service_creation_unmonitored,
               :scheduled_task_creation_unmonitored,
               :run_key_changes_unmonitored,
               :startup_folder_changes_unmonitored,
               :wmi_subscription_changes_unmonitored,
               :persistence_changes_silent,
               :persistence_removal_unverified,
               :trusted_binaries_uninventoried,
               :trusted_binary_execution_unmonitored,
               :script_host_execution_unmonitored,
               :application_allowlist_unenforced,
               :endpoint_telemetry_missing
             ],
             &(&1 in gaps)
           ),
         credential_exposure_ready:
           not Enum.any?(
             [
               :alternate_execution_paths_unmonitored,
               :compiled_binary_provenance_unverified,
               :environment_keyed_execution_undetected,
               :endpoint_protection_coverage_unverified,
               :internal_mfa_unenforced,
               :cleartext_credential_files_unscanned,
               :unattended_install_residue_present,
               :input_capture_indicators_unmonitored,
               :password_vault_access_ungoverned,
               :privileged_credential_rotation_unenforced,
               :credential_memory_protection_disabled,
               :directory_replication_unmonitored,
               :service_account_credentials_weak,
               :cleartext_network_authentication_present,
               :password_hash_storage_weak
             ],
             &(&1 in gaps)
           ),
         lateral_movement_objective_ready:
           not Enum.any?(
             [
               :reusable_credential_reuse_unmonitored,
               :local_admin_passwords_shared,
               :admin_tiering_unenforced,
               :lateral_movement_paths_unmapped,
               :workstation_admin_hops_allowed,
               :admin_protocol_baseline_undefined,
               :remote_service_creation_unmonitored,
               :smb_signing_not_required,
               :legacy_name_resolution_enabled,
               :rogue_authentication_servers_undetected,
               :directory_fanout_silent,
               :collection_access_unmonitored,
               :screen_capture_unmonitored,
               :staging_and_archiving_unmonitored,
               :egress_baseline_unenforced,
               :objective_impact_not_simulated_only
             ],
             &(&1 in gaps)
           ),
         exercise_closure_ready:
           not Enum.any?(
             [
               :reveal_audience_unlimited,
               :action_log_unreconciled,
               :missed_actions_unreviewed,
               :residual_artifacts_unswept,
               :test_artifact_expiry_unverified,
               :case_outcome_unclassified,
               :case_detection_layer_unmapped,
               :selective_replay_undefined,
               :report_sections_incomplete,
               :findings_unclassified,
               :procedure_coverage_unmeasured,
               :historical_trend_untracked,
               :remediation_owner_unaccepted,
               :remediation_milestones_undated,
               :closure_retest_not_required,
               :temporary_access_residue_unverified
             ],
             &(&1 in gaps)
           ),
         retest_automation_ready:
           not Enum.any?(
             [
               :remediation_retest_scope_undefined,
               :people_process_retest_undefined,
               :retest_cases_unmapped,
               :continuous_simulation_cadence_undefined,
               :endpoint_detection_untested,
               :network_detection_untested,
               :monitoring_response_unvalidated,
               :technique_tests_not_decomposed,
               :detection_blind_spots_unrecorded,
               :simulation_safety_bounds_undefined,
               :simulation_scenario_catalog_unreviewed,
               :simulation_deployment_model_undeclared,
               :simulation_technical_report_not_ingestible,
               :simulation_executive_summary_undefined,
               :simulation_results_uncorrelated,
               :index_coverage_unmapped,
               :index_references_unresolved
             ],
             &(&1 in gaps)
           ),
         threat_intelligence_scenario_ready:
           not Enum.any?(
             [
               :adversary_sector_geography_unmatched,
               :adversary_intent_opportunity_capability_unscored,
               :indicator_durability_unclassified,
               :ttp_levels_not_decomposed,
               :tool_technique_links_unmapped,
               :adversary_profile_phases_unstructured,
               :attribution_confidence_unrecorded,
               :profile_unknowns_unmarked,
               :matrix_coverage_layers_not_separated,
               :technique_coverage_unscored,
               :scenario_categories_unnumbered,
               :scenario_phases_unordered,
               :scenario_goal_and_intent_undefined,
               :scenario_techniques_unsequenced,
               :scenario_gaps_unreviewed,
               :emulation_plan_unreviewed,
               :execution_manual_unreviewed,
               :lab_environment_unconfigured,
               :lab_scope_and_rules_unacknowledged
             ],
             &(&1 in gaps)
           ),
         lab_isolation_engagement_ready:
           not Enum.any?(
             [
               :lab_network_mode_unselected,
               :lab_single_interface_unauthorized,
               :lab_addresses_duplicated,
               :lab_address_inventory_unrecorded,
               :lab_connectivity_unverified,
               :default_credentials_unrotated,
               :admin_elevation_unreviewed,
               :remote_access_identity_unbound,
               :tunnel_monitoring_interface_unbound,
               :engagement_scope_undefined,
               :prohibited_actions_undefined,
               :contact_and_comms_undefined,
               :public_exposure_unreviewed,
               :targeted_message_controls_unready,
               :egress_beacon_detection_unready,
               :control_tamper_alerting_unready,
               :isolated_validation_unrecorded
             ],
             &(&1 in gaps)
           ),
         callback_stager_detection_ready:
           not Enum.any?(
             [
               :callback_tls_profile_unreviewed,
               :callback_certificate_anomaly_unchecked,
               :callback_destination_rarity_unchecked,
               :callback_transport_inventory_unrecorded,
               :beacon_interval_statistics_unready,
               :beacon_jitter_tolerance_undefined,
               :callback_expiration_guardrail_unchecked,
               :client_fingerprint_mismatch_unchecked,
               :encoded_staging_entropy_unchecked,
               :encoded_field_bounds_undefined,
               :stager_container_inventory_unrecorded,
               :stager_content_mismatch_unchecked,
               :delivery_chain_correlation_unready,
               :process_lineage_evidence_not_required,
               :agent_session_inventory_unrecorded,
               :agent_session_expiry_undefined,
               :callback_evidence_log_unrecorded
             ],
             &(&1 in gaps)
           ),
         host_discovery_pivot_evidence_ready:
           not Enum.any?(
             [
               :protection_product_query_unmonitored,
               :dns_resolver_configuration_unmonitored,
               :dns_resolver_changes_silent,
               :process_token_integrity_unmonitored,
               :token_privilege_enumeration_unmonitored,
               :discovery_sequence_correlation_unready,
               :privilege_check_suite_execution_unmonitored,
               :unexpected_elevation_prompt_silent,
               :elevation_prompt_decision_unlogged,
               :user_hive_autorun_changes_unmonitored,
               :machine_hive_autorun_changes_unmonitored,
               :scheduled_task_registry_payload_uncorrelated,
               :persistence_artifact_presence_unverified,
               :technique_not_pretested_in_isolation,
               :failed_techniques_undocumented,
               :valid_account_lateral_use_unmonitored,
               :credential_memory_access_silent,
               :pivot_path_session_uncorrelated,
               :agent_last_seen_freshness_unchecked,
               :stale_agent_escalation_undefined
             ],
             &(&1 in gaps)
           ),
         pivot_egress_record_closure_ready:
           not Enum.any?(
             [
               :pivot_relay_listener_unmonitored,
               :hash_reuse_lateral_auth_silent,
               :admin_share_access_unmonitored,
               :per_host_discovery_not_repeated,
               :timestamped_technique_log_incomplete,
               :hardening_variance_unmapped,
               :privileged_group_path_unmonitored,
               :outbound_port_surface_unenumerated,
               :egress_probe_sequence_uncorrelated,
               :archive_creation_before_egress_silent,
               :alternative_protocol_egress_unmonitored,
               :clipboard_access_unmonitored,
               :long_interval_callback_unmonitored,
               :dormant_agent_inventory_unrecorded,
               :reboot_reactivation_unmonitored,
               :machine_hive_custom_key_changes_unmonitored,
               :autostart_value_name_masquerade_unchecked,
               :compromise_topology_unrecorded,
               :assessment_record_hierarchy_undefined,
               :detection_outcome_per_case_unrecorded
             ],
             &(&1 in gaps)
           ),
         coverage_reporting_closure_ready:
           not Enum.any?(
             [
               :organization_records_not_isolated,
               :reusable_template_not_preserved,
               :case_technique_unmapped,
               :case_assets_unrecorded,
               :case_timeline_unrecorded,
               :expected_detection_layers_unrecorded,
               :defensive_response_unpaired,
               :detection_time_unrecorded,
               :coverage_heatmap_unreviewed,
               :logged_vs_detected_undistinguished,
               :historical_risk_trend_untracked,
               :layer_performance_uncompared,
               :retest_remediation_unconfirmed,
               :case_library_not_reusable
             ],
             &(&1 in gaps)
           ),
         technique_coverage_percent: percent(planned, techniques),
         intelligence_led: flag(request, :intelligence_led, false),
         intelligence_profile_complete:
           flag(request, :target_organization_understood, false) and
             flag(request, :adversary_identified, false) and
             flag(request, :evidence_based, false) and
             flag(request, :ttps_extracted, false) and
             flag(request, :techniques_mapped, false) and
             flag(request, :profile_disseminated, false),
         defender_awareness:
           if(mode == :purple_team, do: :aware_and_collaborating, else: :blinded),
         gaps: Enum.reverse(gaps)
       }}
    else
      _other -> {:error, :invalid_request}
    end
  end

  def adversary_emulation_plan(_request), do: {:error, :invalid_request}

  def penetration_result(%{} = request) do
    with {:ok, phases} <- atom_subset(request, :completed_phases, @penetration_phases),
         {:ok, validated} <- count(request, :validated_finding_count),
         {:ok, refuted} <- count(request, :refuted_finding_count),
         {:ok, tester_skill} <- score(request, :tester_skill),
         {:ok, coverage} <- count(request, :coverage_percent) do
      compromised = flag(request, :compromised, false)

      confounders =
        []
        |> add_if(not compromised and tester_skill < 3, :tester_skill_unproven)
        |> add_if(
          not compromised and not flag(request, :timebox_sufficient, false),
          :timebox_short
        )
        |> add_if(not compromised and flag(request, :scope_narrow, false), :scope_narrow)
        |> add_if(not compromised and coverage < 100, :coverage_incomplete)
        |> add_if(
          not compromised and :exploitation not in phases,
          :exploitation_not_attempted
        )

      {:ok,
       %{
         compromised: compromised,
         completed_phases: phases,
         conclusion: if(compromised, do: :susceptibility_proven, else: :inconclusive),
         adversary_equivalent_possible: compromised,
         failure_proves_secure: false,
         complete_view_of_security: false,
         validated_finding_count: validated,
         refuted_finding_count: refuted,
         false_positive_elimination_percent: percent(refuted, validated + refuted),
         confounders: Enum.reverse(confounders)
       }}
    end
  end

  def penetration_result(_request), do: {:error, :invalid_request}

  def operations_evaluation(%{} = request) do
    with {:ok, techniques} <- atom_subset(request, :techniques, @operations_techniques),
         {:ok, authorized} <- atom_subset(request, :authorized_techniques, @operations_techniques) do
      unauthorized = techniques -- authorized

      gaps =
        []
        |> add_if(techniques == [], :techniques_missing)
        |> add_if(unauthorized != [], :technique_authorization_missing)
        |> add_if(
          not flag(request, :sensitive_data_handling_defined, false),
          :data_handling_undefined
        )
        |> add_if(not flag(request, :control_owners_assigned, false), :control_owners_unassigned)
        |> add_if(
          :discarded_media_search in techniques and
            not flag(request, :media_disposal_reviewed, false),
          :media_disposal_unreviewed
        )
        |> add_if(
          :social_engineering in techniques and
            not flag(request, :human_subject_safeguards_defined, false),
          :human_subject_safeguards_missing
        )

      {:ok,
       %{
         ready: gaps == [],
         techniques: techniques,
         unauthorized_techniques: unauthorized,
         each_technique_needs_own_authorization: true,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def operations_evaluation(_request), do: {:error, :invalid_request}

  def framework_capability(%{} = request) do
    with {:ok, stages} <- atom_subset(request, :bundled_stages, @penetration_phases),
         {:ok, operator_skill} <- score(request, :operator_skill) do
      bundled = length(stages) >= 3
      amplification = min(100, length(stages) * 15 + (5 - operator_skill) * 8)

      gaps =
        []
        |> add_if(stages == [], :stages_missing)
        |> add_if(not flag(request, :authorized, false), :authorization_missing)
        |> add_if(
          bundled and operator_skill < 3 and not flag(request, :supervised, false),
          :supervision_missing
        )
        |> add_if(
          :exploitation in stages and not flag(request, :stop_conditions_defined, false),
          :stop_conditions_missing
        )

      {:ok,
       %{
         bundled_stages: stages,
         bundled: bundled,
         operator_skill: operator_skill,
         amplification_score: amplification,
         supervision_required: bundled and operator_skill < 3,
         capability_alone_proves_competence: false,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def framework_capability(_request), do: {:error, :invalid_request}

  def knowledge_level(%{} = request) do
    with {:ok, level} <- kind(request, :knowledge_level, @knowledge_levels) do
      inside = flag(request, :inside_information_provided, false)
      source = flag(request, :source_access, false)

      gaps =
        []
        |> add_if(level == :zero and inside, :zero_knowledge_contaminated)
        |> add_if(level == :full and not inside, :full_knowledge_information_missing)
        |> add_if(level == :full and not source, :source_access_missing)
        |> add_if(level == :partial and not inside, :partial_knowledge_information_missing)

      {:ok,
       %{
         knowledge_level: level,
         test_kind: %{zero: :black_box, partial: :gray_box, full: :white_box}[level],
         inside_information_provided: inside,
         source_access: source,
         consistent: gaps == [],
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def knowledge_level(_request), do: {:error, :invalid_request}

  def testing_method_plan(%{} = request) do
    with {:ok, methods} <- atom_subset(request, :methods, @testing_methods) do
      gaps =
        []
        |> add_if(methods == [], :methods_missing)
        |> add_if(not flag(request, :authorized, false), :authorization_missing)
        |> add_if(
          :phishing_campaign in methods and not flag(request, :defanged, false),
          :phishing_not_defanged
        )
        |> add_if(
          :password_assessment in methods and flag(request, :raw_passwords_collected, false),
          :raw_password_collection_forbidden
        )
        |> add_if(
          :interception_proxy in methods and not flag(request, :proxy_scope_defined, false),
          :proxy_scope_undefined
        )

      {:ok,
       %{
         ready: gaps == [],
         methods: methods,
         usable_independently_or_combined: true,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def testing_method_plan(_request), do: {:error, :invalid_request}

  def code_review(%{} = request) do
    with {:ok, total_lines} <- count(request, :total_line_count),
         {:ok, reviewed_lines} <- count(request, :reviewed_line_count),
         {:ok, reviewers} <- count(request, :reviewer_count) do
      formal = flag(request, :formal_review, false)
      tool_assisted = flag(request, :tool_assisted, false)
      paired = flag(request, :paired_review, false)

      gaps =
        []
        |> add_if(formal and reviewed_lines < total_lines, :formal_review_incomplete)
        |> add_if(reviewers == 0, :reviewer_missing)
        |> add_if(not formal and not tool_assisted and not paired, :review_method_missing)
        |> add_if(
          tool_assisted and not flag(request, :findings_manually_triaged, false),
          :tool_findings_untriaged
        )
        |> add_if(
          flag(request, :unsafe_function_patterns_checked, false) == false,
          :unsafe_patterns_unchecked
        )
        |> add_if(
          not flag(request, :compiler_checks_enabled, false),
          :compiler_checks_disabled
        )

      {:ok,
       %{
         coverage_percent: percent(reviewed_lines, total_lines),
         formal_review: formal,
         lightweight: paired or tool_assisted,
         static_analysis: true,
         tool_alone_sufficient: false,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def code_review(_request), do: {:error, :invalid_request}

  def fuzzing_plan(%{} = request) do
    with {:ok, max_length} <- positive_count(request, :max_input_length),
         {:ok, rounds} <- positive_count(request, :round_count),
         {:ok, crashes} <- count(request, :crash_count),
         {:ok, triaged} <- count(request, :triaged_crash_count) do
      gaps =
        []
        |> add_if(not flag(request, :authorized, false), :authorization_missing)
        |> add_if(not flag(request, :lengths_grow_incrementally, false), :growth_pattern_missing)
        |> add_if(not flag(request, :unexpected_inputs_used, false), :unexpected_inputs_missing)
        |> add_if(not flag(request, :crash_monitoring, false), :crash_monitoring_missing)
        |> add_if(crashes > triaged, :crashes_untriaged)
        |> add_if(
          flag(request, :production_target, false) and
            not flag(request, :maintenance_window, false),
          :maintenance_window_missing
        )

      {:ok,
       %{
         ready: gaps == [],
         max_input_length: max_length,
         round_count: rounds,
         crash_count: crashes,
         black_box: true,
         crash_indicates_bounds_failure: crashes > 0,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def fuzzing_plan(_request), do: {:error, :invalid_request}

  def web_application_testing(%{} = request) do
    gaps =
      []
      |> add_if(not flag(request, :authorized, false), :authorization_missing)
      |> add_if(not flag(request, :interception_proxy_used, false), :proxy_missing)
      |> add_if(not flag(request, :dynamic_scanner_used, false), :scanner_missing)
      |> add_if(not flag(request, :code_analysis_done, false), :code_analysis_missing)
      |> add_if(not flag(request, :fuzzing_done, false), :fuzzing_missing)
      |> add_if(
        flag(request, :certificate_warning_seen, false) and
          not flag(request, :proxy_certificate_expected, false),
        :certificate_warning_unexplained
      )
      |> add_if(
        flag(request, :raw_session_values_recorded, false),
        :raw_session_recording_forbidden
      )
      |> add_if(not flag(request, :hidden_fields_reviewed, false), :hidden_fields_unreviewed)
      |> add_if(
        not flag(request, :authentication_data_reviewed, false),
        :authentication_data_unreviewed
      )

    {:ok,
     %{
       ready: gaps == [],
       proxy_is_primary_dynamic_tool: true,
       scanner_automates_but_does_not_replace_review: true,
       certificate_warning_expected_with_proxy: flag(request, :proxy_certificate_expected, false),
       gaps: Enum.reverse(gaps)
     }}
  end

  def web_application_testing(_request), do: {:error, :invalid_request}

  def password_assessment_plan(%{} = request) do
    with {:ok, attacks} <- atom_subset(request, :attack_types, @password_attack_types),
         {:ok, hash_strength} <- score(request, :hash_strength) do
      offline =
        Enum.any?(attacks, &(&1 in [:dictionary, :incremental, :brute_force, :rainbow_table]))

      gaps =
        []
        |> add_if(attacks == [], :attack_types_missing)
        |> add_if(not flag(request, :authorized, false), :authorization_missing)
        |> add_if(
          flag(request, :raw_passwords_collected, false),
          :raw_password_collection_forbidden
        )
        |> add_if(
          offline and not flag(request, :hashes_obtained_lawfully, false),
          :hash_provenance_missing
        )
        |> add_if(not flag(request, :salted_hashes, false), :unsalted_hashes)
        |> add_if(hash_strength < 3, :hash_strength_low)
        |> add_if(
          :dictionary in attacks and not flag(request, :dictionary_tuned_to_audience, false),
          :dictionary_not_tuned
        )
        |> add_if(
          :online_guessing in attacks and not flag(request, :rate_limited, false),
          :rate_limit_missing
        )
        |> add_if(
          :rainbow_table in attacks and flag(request, :salted_hashes, false) and
            not flag(request, :precomputation_still_assessed, false),
          :precomputation_assessment_missing
        )

      {:ok,
       %{
         ready: gaps == [],
         attack_types: attacks,
         offline_cracking: offline,
         online_guessing: :online_guessing in attacks,
         hash_reversible: false,
         salt_defeats_shared_precomputation: flag(request, :salted_hashes, false),
         brute_force_bounded_by_time_and_hash_strength: true,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def password_assessment_plan(_request), do: {:error, :invalid_request}

  def phishing_campaign(%{} = request) do
    with {:ok, sent} <- count(request, :sent_count),
         {:ok, clicked} <- count(request, :clicked_count),
         {:ok, reported} <- count(request, :reported_count) do
      gaps =
        []
        |> add_if(not flag(request, :authorized, false), :authorization_missing)
        |> add_if(not flag(request, :defanged, false), :campaign_not_defanged)
        |> add_if(not flag(request, :mirrors_current_tactics, false), :tactics_unrealistic)
        |> add_if(not flag(request, :teaching_moment_provided, false), :teaching_moment_missing)
        |> add_if(flag(request, :shame_or_punishment_goal, false), :punitive_goal_forbidden)
        |> add_if(not flag(request, :patching_continues, false), :patching_neglected)
        |> add_if(clicked > sent or reported > sent, :counts_inconsistent)

      {:ok,
       %{
         ready: gaps == [],
         sent_count: sent,
         click_percent: percent(clicked, sent),
         report_percent: percent(reported, sent),
         goal: :raise_posture_and_awareness,
         replaces_patching: false,
         client_side_weak_link_measured: sent > 0,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def phishing_campaign(_request), do: {:error, :invalid_request}

  def security_report(%{} = request) do
    with {:ok, findings} <- count(request, :finding_count),
         {:ok, prioritized} <- count(request, :prioritized_count),
         {:ok, remediation_capacity} <- count(request, :remediation_capacity_count) do
      gaps =
        []
        |> add_if(prioritized < findings, :findings_unprioritized)
        |> add_if(not flag(request, :remediation_defined, false), :remediation_missing)
        |> add_if(not flag(request, :root_cause_included, false), :root_cause_missing)
        |> add_if(not flag(request, :owners_assigned, false), :owners_unassigned)
        |> add_if(not flag(request, :management_audience_defined, false), :audience_undefined)
        |> add_if(findings > remediation_capacity, :report_volume_exceeds_capacity)
        |> add_if(
          flag(request, :testing_caused_harm, false) and
            not flag(request, :harm_disclosed, false),
          :testing_harm_undisclosed
        )

      {:ok,
       %{
         actionable: gaps == [],
         finding_count: findings,
         prioritized_count: prioritized,
         enumeration_alone_raises_posture: false,
         goal: :effect_change,
         testing_without_remediation_can_harm: true,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def security_report(_request), do: {:error, :invalid_request}

  def root_cause_analysis(%{} = request) do
    with {:ok, finding} <- hash(request, :finding_hash),
         {:ok, process} <- hash(request, :process_hash),
         {:ok, repeats} <- count(request, :repeat_count) do
      gaps =
        []
        |> add_if(not flag(request, :flaw_fixed, false), :flaw_unfixed)
        |> add_if(not flag(request, :enabling_cause_identified, false), :enabling_cause_missing)
        |> add_if(not flag(request, :process_assessed, false), :process_unassessed)
        |> add_if(
          not flag(request, :preventive_change_defined, false),
          :preventive_change_missing
        )
        |> add_if(
          repeats > 0 and not flag(request, :repeat_pattern_tracked, false),
          :repeats_untracked
        )
        |> add_if(not flag(request, :audit_process_review_included, false), :audit_review_missing)

      {:ok,
       %{
         complete: gaps == [],
         finding_hash: finding,
         process_hash: process,
         repeat_count: repeats,
         find_and_fix_alone_sufficient: false,
         recurrence_expected_without_cause: not flag(request, :enabling_cause_identified, false),
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def root_cause_analysis(_request), do: {:error, :invalid_request}

  def security_audit_assessment(%{} = request) do
    with {:ok, standards} <- count(request, :standard_count),
         {:ok, auditor} <- hash(request, :auditor_hash),
         {:ok, operator} <- hash(request, :operator_hash) do
      third_party = flag(request, :third_party_auditor, false)

      gaps =
        []
        |> add_if(standards == 0, :standard_missing)
        |> add_if(auditor == operator, :auditor_conflict_of_interest)
        |> add_if(not flag(request, :compliance_measured, false), :compliance_unmeasured)
        |> add_if(
          flag(request, :regulatory_audit, false) and not third_party and
            not flag(request, :third_party_exception_approved, false),
          :third_party_auditor_missing
        )
        |> add_if(
          third_party and not flag(request, :data_collection_supported, false),
          :data_collection_unsupported
        )
        |> add_if(
          third_party and not flag(request, :noncompliance_questions_answered, false),
          :noncompliance_questions_open
        )
        |> add_if(
          third_party and not flag(request, :findings_addressed, false),
          :findings_unaddressed
        )

      {:ok,
       %{
         ready: gaps == [],
         standard_count: standards,
         multiple_standards_possible: standards > 1,
         compliance_equals_security: false,
         third_party_auditor: third_party,
         independent: auditor != operator,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def security_audit_assessment(_request), do: {:error, :invalid_request}

  def key_security_processes(%{} = request) do
    with {:ok, assessed} <- atom_subset(request, :assessed_processes, @key_security_processes) do
      missing = @key_security_processes -- assessed

      gaps =
        []
        |> add_if(missing != [], :key_processes_unassessed)
        |> add_if(
          :backup_recovery_verification in assessed and
            not flag(request, :restore_tested, false),
          :restore_untested
        )
        |> add_if(
          :log_review in assessed and not flag(request, :logs_actually_reviewed, false),
          :logs_not_reviewed
        )
        |> add_if(
          :disaster_recovery_business_continuity in assessed and
            not flag(request, :continuity_exercised, false),
          :continuity_unexercised
        )

      {:ok,
       %{
         complete: gaps == [],
         assessed_processes: assessed,
         missing_processes: missing,
         coverage_percent: percent(length(assessed), length(@key_security_processes)),
         audit_relevant: true,
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def key_security_processes(_request), do: {:error, :invalid_request}

  def key_process_evidence(%{} = request) do
    with {:ok, assessed} <- atom_subset(request, :assessed_processes, @key_security_processes),
         {:ok, counts} <- evidence_counts(request),
         :ok <- valid_evidence?(request, assessed, counts) do
      missing = @key_security_processes -- assessed

      gaps =
        []
        |> add_if(missing != [], :key_processes_unassessed)
        |> account_evidence_gaps(request, assessed, counts)
        |> backup_evidence_gaps(request, assessed, counts)
        |> log_evidence_gaps(request, assessed, counts)
        |> training_evidence_gaps(request, assessed, counts)
        |> add_if(
          :disaster_recovery_business_continuity in assessed and
            not flag(request, :continuity_exercised, false),
          :continuity_unexercised
        )

      {:ok,
       %{
         complete: gaps == [],
         assessed_processes: assessed,
         missing_processes: missing,
         coverage_percent: percent(length(assessed), length(@key_security_processes)),
         evidence_coverage: %{
           account_management: account_evidence_coverage(counts),
           backup_recovery_verification:
             evidence_percent(counts.restore_tested_backup_count, counts.backup_count),
           log_review:
             evidence_percent(counts.reviewed_log_source_count, counts.log_source_count),
           security_training_awareness:
             evidence_percent(counts.trained_end_user_count, counts.end_user_count)
         },
         gaps: Enum.reverse(gaps)
       }}
    end
  end

  def key_process_evidence(_request), do: {:error, :invalid_request}

  @evidence_count_fields [
    :account_count,
    :reviewed_account_count,
    :grant_count,
    :approved_grant_count,
    :privileged_account_count,
    :monitored_privileged_account_count,
    :dormant_account_count,
    :backup_count,
    :restore_tested_backup_count,
    :log_source_count,
    :reviewed_log_source_count,
    :end_user_count,
    :trained_end_user_count,
    :access_review_cadence_days,
    :oldest_access_review_days,
    :restore_cadence_days,
    :last_restore_test_days,
    :log_review_cadence_days,
    :oldest_unreviewed_log_days,
    :awareness_cadence_days,
    :last_awareness_training_days
  ]

  defp evidence_counts(request) do
    Enum.reduce_while(@evidence_count_fields, {:ok, %{}}, fn field, {:ok, counts} ->
      case count(request, field) do
        {:ok, value} -> {:cont, {:ok, Map.put(counts, field, value)}}
        _other -> {:halt, {:error, :invalid_request}}
      end
    end)
  end

  defp valid_evidence?(_request, assessed, counts) do
    consistent =
      counts.reviewed_account_count <= counts.account_count and
        counts.approved_grant_count <= counts.grant_count and
        counts.monitored_privileged_account_count <= counts.privileged_account_count and
        counts.dormant_account_count <= counts.account_count and
        counts.restore_tested_backup_count <= counts.backup_count and
        counts.reviewed_log_source_count <= counts.log_source_count and
        counts.trained_end_user_count <= counts.end_user_count

    cadences =
      (:account_management not in assessed or counts.access_review_cadence_days > 0) and
        (:backup_recovery_verification not in assessed or counts.restore_cadence_days > 0) and
        (:log_review not in assessed or counts.log_review_cadence_days > 0) and
        (:security_training_awareness not in assessed or counts.awareness_cadence_days > 0)

    if consistent and cadences, do: :ok, else: {:error, :invalid_request}
  end

  defp account_evidence_gaps(gaps, _request, assessed, counts) do
    if :account_management in assessed do
      gaps
      |> add_if(
        counts.account_count == 0 or counts.reviewed_account_count < counts.account_count,
        :accounts_unreviewed
      )
      |> add_if(
        counts.approved_grant_count < counts.grant_count,
        :grants_without_documented_approval
      )
      |> add_if(
        counts.monitored_privileged_account_count < counts.privileged_account_count,
        :privileged_accounts_unmonitored
      )
      |> add_if(counts.dormant_account_count > 0, :dormant_accounts_present)
      |> add_if(
        counts.oldest_access_review_days > counts.access_review_cadence_days,
        :access_review_overdue
      )
    else
      gaps
    end
  end

  defp backup_evidence_gaps(gaps, _request, assessed, counts) do
    if :backup_recovery_verification in assessed do
      gaps
      |> add_if(
        counts.backup_count == 0 or
          counts.restore_tested_backup_count < counts.backup_count,
        :backups_restore_untested
      )
      |> add_if(
        counts.last_restore_test_days > counts.restore_cadence_days,
        :restore_test_overdue
      )
    else
      gaps
    end
  end

  defp log_evidence_gaps(gaps, _request, assessed, counts) do
    if :log_review in assessed do
      gaps
      |> add_if(
        counts.log_source_count == 0 or
          counts.reviewed_log_source_count < counts.log_source_count,
        :log_sources_unreviewed
      )
      |> add_if(
        counts.oldest_unreviewed_log_days > counts.log_review_cadence_days,
        :log_review_overdue
      )
    else
      gaps
    end
  end

  defp training_evidence_gaps(gaps, _request, assessed, counts) do
    if :security_training_awareness in assessed do
      gaps
      |> add_if(
        counts.end_user_count == 0 or counts.trained_end_user_count < counts.end_user_count,
        :end_users_untrained
      )
      |> add_if(
        counts.last_awareness_training_days > counts.awareness_cadence_days,
        :awareness_training_overdue
      )
    else
      gaps
    end
  end

  defp account_evidence_coverage(counts) do
    coverage =
      [
        evidence_percent(counts.reviewed_account_count, counts.account_count),
        optional_percent(counts.approved_grant_count, counts.grant_count),
        optional_percent(
          counts.monitored_privileged_account_count,
          counts.privileged_account_count
        )
      ]
      |> Enum.min()

    if counts.dormant_account_count > 0, do: min(coverage, 99), else: coverage
  end

  defp evidence_percent(_part, 0), do: 0
  defp evidence_percent(part, whole), do: min(100, div(part * 100, whole))

  defp optional_percent(_part, 0), do: 100
  defp optional_percent(part, whole), do: evidence_percent(part, whole)

  defp prioritize(finding) do
    severity = finding.criticality * finding.likelihood * finding.impact
    band = severity_band(severity)
    efficiency = div(severity * 10, max(finding.remediation_cost, 1))

    incomplete =
      finding.criticality == 0 or finding.likelihood == 0 or finding.impact == 0 or
        finding.remediation_cost == 0

    Map.merge(finding, %{
      severity: severity,
      severity_band: band,
      priority_score: severity * 10 + min(efficiency, 50),
      incompletely_assessed: incomplete,
      overdue: finding.due_in_days < 0 and finding.status in [:open, :remediating, :reopened]
    })
  end

  defp severity_band(severity) when severity >= 80, do: 4
  defp severity_band(severity) when severity >= 45, do: 3
  defp severity_band(severity) when severity >= 20, do: 2
  defp severity_band(severity) when severity > 0, do: 1
  defp severity_band(_severity), do: 0

  defp method_risk(:version_inference), do: :lower_risk_more_false_positives
  defp method_risk(:active_interrogation), do: :stronger_evidence_higher_crash_risk
  defp method_risk(:exploitation), do: :highest_outage_and_corruption_risk

  defp findings(request) do
    case Map.get(request, :findings) do
      values when is_list(values) and length(values) <= @max_findings ->
        if Enum.all?(values, &valid_finding?/1) do
          {:ok, values}
        else
          {:error, :invalid_request}
        end

      _other ->
        {:error, :invalid_request}
    end
  end

  defp valid_finding?(%{
         finding_hash: finding,
         asset_hash: asset,
         owner_hash: owner,
         criticality: criticality,
         likelihood: likelihood,
         impact: impact,
         remediation_cost: cost,
         due_in_days: due,
         status: status
       })
       when is_binary(finding) and finding != "" and is_binary(asset) and asset != "" and
              is_binary(owner) and owner != "" and is_integer(criticality) and
              criticality >= 0 and criticality <= 5 and is_integer(likelihood) and
              likelihood >= 0 and likelihood <= 5 and is_integer(impact) and impact >= 0 and
              impact <= 5 and is_integer(cost) and cost >= 0 and is_integer(due) do
    status in @finding_statuses
  end

  defp valid_finding?(_finding), do: false

  defp atom_subset(request, key, allowed) do
    case Map.get(request, key, []) do
      values when is_list(values) and length(values) <= @max_items ->
        if Enum.all?(values, &(&1 in allowed)) do
          {:ok, Enum.uniq(values)}
        else
          {:error, :invalid_request}
        end

      _other ->
        {:error, :invalid_request}
    end
  end

  defp kind(request, key, allowed) do
    value = Map.get(request, key)
    if value in allowed, do: {:ok, value}, else: {:error, :invalid_request}
  end

  defp hash(request, key) do
    case Map.get(request, key) do
      value when is_binary(value) and value != "" -> {:ok, value}
      _other -> {:error, :invalid_request}
    end
  end

  defp count(request, key) do
    case Map.get(request, key, 0) do
      value when is_integer(value) and value >= 0 -> {:ok, value}
      _other -> {:error, :invalid_request}
    end
  end

  defp positive_count(request, key) do
    case count(request, key) do
      {:ok, value} when value > 0 -> {:ok, value}
      _other -> {:error, :invalid_request}
    end
  end

  defp integer(request, key) do
    case Map.get(request, key) do
      value when is_integer(value) -> {:ok, value}
      _other -> {:error, :invalid_request}
    end
  end

  defp score(request, key) do
    case Map.get(request, key) do
      value when is_integer(value) and value >= 0 and value <= 5 -> {:ok, value}
      _other -> {:error, :invalid_request}
    end
  end

  defp port(request) do
    case Map.get(request, :port) do
      value when is_integer(value) and value >= 0 and value <= 65_535 -> {:ok, value}
      _other -> {:error, :invalid_request}
    end
  end

  defp percent(_part, 0), do: 100
  defp percent(part, whole), do: min(100, div(part * 100, whole))

  defp flag(request, key, default) do
    case Map.get(request, key, default) do
      value when is_boolean(value) -> value
      _other -> default
    end
  end

  defp add_if(reasons, true, reason), do: [reason | reasons]
  defp add_if(reasons, false, _reason), do: reasons
end
