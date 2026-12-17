defmodule AEliteEstrangeira.Illuminati.SecurityAssessmentTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.SecurityAssessment

  defp holistic(overrides \\ %{}) do
    Map.merge(
      %{
        completed_pillars: [:technical_testing, :process_assessment, :security_audit],
        test_types: [:vulnerability_assessment, :network_penetration, :source_code_analysis],
        critical_asset_count: 10,
        tested_critical_asset_count: 10,
        age_days: 30,
        scope_defined: true,
        owner_assigned: true,
        internal_only: false,
        external_exposure_reviewed: true
      },
      overrides
    )
  end

  defp finding(overrides \\ %{}) do
    Map.merge(
      %{
        finding_hash: "f1",
        asset_hash: "a1",
        owner_hash: "o1",
        criticality: 5,
        likelihood: 4,
        impact: 5,
        remediation_cost: 10,
        due_in_days: 7,
        status: :open
      },
      overrides
    )
  end

  defp audit(overrides \\ %{}) do
    Map.merge(
      %{
        audit_kinds: [:internal, :external],
        auditor_hash: "auditor",
        operator_hash: "operator",
        checklist_version: 3,
        months_since_audit: 2,
        interval_months: 6,
        logs_reviewed: true,
        logs_time_synchronized: true,
        logs_tamper_protected: true,
        logs_retained: true,
        prior_results_preserved: true
      },
      overrides
    )
  end

  defp authorization(overrides \\ %{}) do
    Map.merge(
      %{
        test_type: :network_penetration,
        scan_method: :active_interrogation,
        intrusiveness: 4,
        authorized: true,
        scope_defined: true,
        rules_defined: true,
        stop_conditions_defined: true,
        data_handling_defined: true,
        escalation_contact_defined: true,
        maintenance_window: true,
        fragile_systems_excluded: true,
        rate_limited: true,
        automatic_stop: true
      },
      overrides
    )
  end

  test "catalogs are closed and complete" do
    assert :technical_testing in SecurityAssessment.pillars()
    assert :password_assessment in SecurityAssessment.test_types()
    assert SecurityAssessment.audit_kinds() == [:internal, :external]
    assert :open_or_filtered in SecurityAssessment.port_states()
    assert :ipv6_neighbor in SecurityAssessment.discovery_methods()
  end

  test "holistic assessment joins testing process and audit" do
    assert {:ok, result} = SecurityAssessment.holistic_assessment(holistic())
    assert result.holistic
    assert result.missing_pillars == []
    assert result.critical_asset_coverage_percent == 100
  end

  test "scan alone is not holistic" do
    request =
      holistic(%{
        completed_pillars: [:technical_testing],
        test_types: [:vulnerability_assessment]
      })

    assert {:ok, result} = SecurityAssessment.holistic_assessment(request)
    refute result.holistic
    assert :scan_alone_not_holistic in result.gaps
    assert :process_assessment in result.missing_pillars
  end

  test "untested critical assets and stale assessment are gaps" do
    request = holistic(%{tested_critical_asset_count: 4, age_days: 400})
    assert {:ok, result} = SecurityAssessment.holistic_assessment(request)
    assert result.critical_asset_coverage_percent == 40
    assert :critical_assets_untested in result.gaps
    assert :assessment_stale in result.gaps
  end

  test "internal scope must review external exposure" do
    request = holistic(%{internal_only: true, external_exposure_reviewed: false})
    assert {:ok, result} = SecurityAssessment.holistic_assessment(request)
    assert :external_exposure_unreviewed in result.gaps
  end

  test "severe critical finding outranks cheap minor finding" do
    minor =
      finding(%{
        finding_hash: "minor",
        criticality: 1,
        likelihood: 2,
        impact: 2,
        remediation_cost: 1
      })

    assert {:ok, result} =
             SecurityAssessment.prioritize_findings(%{findings: [minor, finding()]})

    assert hd(result.findings).finding_hash == "f1"
    assert length(result.roadmap) == 2
  end

  test "incomplete and overdue findings are flagged" do
    incomplete = finding(%{likelihood: 0, due_in_days: -2})
    assert {:ok, result} = SecurityAssessment.prioritize_findings(%{findings: [incomplete]})
    assert result.incomplete_count == 1
    assert result.overdue_count == 1
  end

  test "invalid finding is rejected" do
    assert {:error, :invalid_request} =
             SecurityAssessment.prioritize_findings(%{findings: [finding(%{impact: 9})]})
  end

  test "accepted risk needs independent approval and expiry" do
    request = %{
      owner_hash: "owner",
      approver_hash: "manager",
      rationale_hash: "rationale",
      expires_in_days: 90,
      management_approved: true,
      review_scheduled: true
    }

    assert {:ok, result} = SecurityAssessment.accepted_risk(request)
    assert result.accepted
    refute result.governance_exception
  end

  test "expired self approved risk remains exception" do
    request = %{
      owner_hash: "owner",
      approver_hash: "owner",
      rationale_hash: "rationale",
      expires_in_days: -1,
      management_approved: false,
      review_scheduled: false
    }

    assert {:ok, result} = SecurityAssessment.accepted_risk(request)
    refute result.accepted
    assert :acceptance_expired in result.gaps
    assert :owner_self_approved in result.gaps
  end

  test "audit plan requires internal external and independence" do
    assert {:ok, result} = SecurityAssessment.audit_plan(audit())
    assert result.ready
    assert result.independent
    assert result.due_care_evidence
  end

  test "operator cannot audit own environment" do
    assert {:ok, result} =
             SecurityAssessment.audit_plan(audit(%{auditor_hash: "operator"}))

    assert :auditor_conflict_of_interest in result.gaps
  end

  test "audit evidence and triggers are checked" do
    request =
      audit(%{
        logs_reviewed: false,
        major_change: true,
        incident_occurred: true,
        unannounced: true
      })

    assert {:ok, result} = SecurityAssessment.audit_plan(request)
    assert :logs_not_reviewed in result.gaps
    assert :major_change_audit_missing in result.gaps
    assert :incident_audit_missing in result.gaps
    assert :unannounced_audit_unauthorized in result.gaps
  end

  test "finding links to failed process control" do
    request = %{
      finding_hash: "f1",
      control_hash: "c1",
      owner_hash: "o1",
      expected_control_defined: true,
      failure_mode_recorded: true,
      root_cause_recorded: true,
      remediation_defined: true,
      verification_defined: true
    }

    assert {:ok, result} = SecurityAssessment.process_linkage(request)
    assert result.linked
    assert result.repeat_tracking_by_control
  end

  test "newly disclosed finding does not force process failure" do
    request = %{
      finding_hash: "f1",
      control_hash: "c1",
      owner_hash: "o1",
      expected_control_defined: true,
      newly_disclosed: true,
      remediation_defined: true,
      verification_defined: true
    }

    assert {:ok, result} = SecurityAssessment.process_linkage(request)
    assert result.linked
    refute result.process_failure_forced
  end

  test "authorized intrusive test can run with safeguards" do
    assert {:ok, result} = SecurityAssessment.test_authorization(authorization())
    assert result.authorized_to_run
  end

  test "intrusive test needs window exclusions and stop" do
    request =
      authorization(%{
        maintenance_window: false,
        fragile_systems_excluded: false,
        automatic_stop: false
      })

    assert {:ok, result} = SecurityAssessment.test_authorization(request)
    assert :maintenance_window_missing in result.gaps
    assert :fragile_systems_not_excluded in result.gaps
    assert :automatic_stop_missing in result.gaps
  end

  test "password assessment never collects raw passwords" do
    request =
      authorization(%{test_type: :password_assessment, raw_passwords_collected: true})

    assert {:ok, result} = SecurityAssessment.test_authorization(request)
    assert :raw_password_collection_forbidden in result.gaps
  end

  test "exploitation is outside vulnerability assessment" do
    request =
      authorization(%{test_type: :vulnerability_assessment, scan_method: :exploitation})

    assert {:ok, result} = SecurityAssessment.test_authorization(request)
    assert :exploitation_outside_assessment_scope in result.gaps
  end

  test "attack surface covers server and client software" do
    request = %{
      listening_service_count: 4,
      unnecessary_service_count: 0,
      externally_exposed_service_count: 1,
      client_applications: [:browser, :email_client, :document_reader],
      unpatched_client_count: 0,
      baseline_drift_count: 0,
      inbound_firewall_validated: true,
      outbound_firewall_validated: true,
      endpoint_services_inventoried: true,
      client_patch_coverage_measured: true,
      unused_plugins_removed: true,
      active_content_restricted: true
    }

    assert {:ok, result} = SecurityAssessment.attack_surface(request)
    assert result.server_surface_bounded
    assert result.client_surface_controlled
    assert result.gaps == []
  end

  test "surface drift and unpatched clients raise exposure" do
    request = %{
      listening_service_count: 10,
      unnecessary_service_count: 2,
      externally_exposed_service_count: 4,
      client_applications: [:browser, :runtime],
      unpatched_client_count: 3,
      baseline_drift_count: 2
    }

    assert {:ok, result} = SecurityAssessment.attack_surface(request)
    assert result.exposure_score > 50
    assert :baseline_drift_present in result.gaps
    assert :unpatched_client_applications in result.gaps
  end

  test "reconnaissance exposure is scored by source" do
    request = %{exposed_sources: [:dns_records, :email_addresses, :job_postings]}
    assert {:ok, result} = SecurityAssessment.reconnaissance_exposure(request)
    assert result.exposed_source_count == 3
    assert result.sensitive_source_count == 2
    assert result.technology_details_should_be_reduced
  end

  test "arp does not cross routed boundary" do
    request = %{method: :arp, responded: true, same_layer2: false}
    assert {:ok, result} = SecurityAssessment.host_discovery(request)
    assert result.host_state == :unknown
    assert :arp_does_not_cross_routed_boundary in result.limitations
  end

  test "icmp response proves live but silence proves nothing" do
    assert {:ok, live} =
             SecurityAssessment.host_discovery(%{method: :icmp_timestamp, responded: true})

    assert live.host_state == :live

    assert {:ok, silent} =
             SecurityAssessment.host_discovery(%{
               method: :icmp_echo,
               responded: false,
               icmp_filtered: true
             })

    assert silent.host_state == :unknown
    refute silent.absence_proves_dead
  end

  test "tcp syn ack is open and reset is closed" do
    assert {:ok, open} =
             SecurityAssessment.port_classification(%{
               protocol: :tcp,
               port: 443,
               response: :syn_ack
             })

    assert open.state == :open

    assert {:ok, closed} =
             SecurityAssessment.port_classification(%{
               protocol: :tcp,
               port: 443,
               response: :reset
             })

    assert closed.state == :closed
  end

  test "silent udp remains open or filtered" do
    assert {:ok, result} =
             SecurityAssessment.port_classification(%{
               protocol: :udp,
               port: 50_000,
               response: :none
             })

    assert result.state == :open_or_filtered
    assert result.payload_sensitive
    refute result.forced_binary_state
  end

  test "invalid port is rejected" do
    assert {:error, :invalid_request} =
             SecurityAssessment.port_classification(%{protocol: :tcp, port: 70_000})
  end

  test "strong fingerprint can support enforcement" do
    request = %{active_signal_count: 4, passive_signal_count: 2, conflicting_signal_count: 0}
    assert {:ok, result} = SecurityAssessment.fingerprint(request)
    assert result.enforcement_ready
    refute result.version_alone_proves_vulnerability
  end

  test "banner backport and middlebox reduce confidence" do
    request = %{
      active_signal_count: 2,
      passive_signal_count: 0,
      conflicting_signal_count: 1,
      banner_only: true,
      backported_fix_possible: true,
      nat_proxy_or_load_balancer: true
    }

    assert {:ok, result} = SecurityAssessment.fingerprint(request)
    refute result.enforcement_ready
    assert :banner_may_be_spoofed_or_suppressed in result.gaps
    assert :version_may_hide_backported_fix in result.gaps
  end

  test "passive fingerprint needs corroboration" do
    request = %{active_signal_count: 0, passive_signal_count: 3, conflicting_signal_count: 0}
    assert {:ok, result} = SecurityAssessment.fingerprint(request)
    assert :passive_result_needs_active_corroboration in result.gaps
  end

  test "vulnerability assessment reports coverage and limits" do
    request = %{
      scan_method: :version_inference,
      in_scope_asset_count: 100,
      scanned_asset_count: 90,
      database_age_days: 2,
      finding_count: 20,
      false_positive_count: 5,
      reopened_count: 1,
      scope_segmented: true,
      exclusions_recorded: true,
      provenance_recorded: true
    }

    assert {:ok, result} = SecurityAssessment.vulnerability_assessment(request)
    assert result.coverage_percent == 90
    assert result.false_positive_percent == 25
    refute result.clean_result_proves_secure
    refute result.business_impact_proven
  end

  test "stale data and unsegmented scope are gaps" do
    request = %{
      scan_method: :active_interrogation,
      in_scope_asset_count: 10,
      scanned_asset_count: 10,
      database_age_days: 30,
      finding_count: 0,
      false_positive_count: 0,
      reopened_count: 0
    }

    assert {:ok, result} = SecurityAssessment.vulnerability_assessment(request)
    assert :vulnerability_data_stale in result.gaps
    assert :scope_not_segmented in result.gaps
  end

  test "closure requires passed retest" do
    request = %{
      status: :remediated,
      evidence_state: :behavior_confirmed,
      retested: true,
      retest_passed: true,
      owner_assigned: true,
      due_date_assigned: true
    }

    assert {:ok, result} = SecurityAssessment.finding_closure(request)
    assert result.closable
    refute result.owner_assertion_alone_closes
  end

  test "inference is not proof and duplicates must link" do
    request = %{
      status: :open,
      evidence_state: :inferred_vulnerable,
      treated_as_proven: true,
      duplicate_sources: true,
      owner_assigned: true,
      due_date_assigned: true
    }

    assert {:ok, result} = SecurityAssessment.finding_closure(request)
    assert :inference_treated_as_proof in result.gaps
    assert :duplicates_unlinked in result.gaps
  end

  test "exploitation sequence is not mandatory" do
    assert {:ok, result} =
             SecurityAssessment.exploitation_sequence(%{observed_stages: [:exploitation]})

    refute result.sequence_mandatory
    assert result.direct_exploitation_possible
    refute result.absence_of_scanning_proves_safety
  end

  test "invalid requests are rejected" do
    assert {:error, :invalid_request} = SecurityAssessment.holistic_assessment(:bad)
    assert {:error, :invalid_request} = SecurityAssessment.audit_plan(%{})
    assert {:error, :invalid_request} = SecurityAssessment.fingerprint(%{active_signal_count: -1})
  end
end
