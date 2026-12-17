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
    :process_assessment,
    :security_audit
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
  @max_findings 10_000
  @max_items 10_000
  @stale_assessment_days 365
  @stale_database_days 7

  def pillars, do: @pillars
  def test_types, do: @test_types
  def audit_kinds, do: @audit_kinds
  def finding_statuses, do: @finding_statuses
  def evidence_states, do: @evidence_states
  def scan_methods, do: @scan_methods
  def protocols, do: @protocols
  def port_states, do: @port_states
  def discovery_methods, do: @discovery_methods
  def recon_sources, do: @recon_sources
  def client_applications, do: @client_applications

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
        |> add_if(expires_in_days < 0, :acceptance_expired)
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
             :exploitation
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
