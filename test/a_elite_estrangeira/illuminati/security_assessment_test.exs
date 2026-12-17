defmodule AEliteEstrangeira.Illuminati.SecurityAssessmentTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.SecurityAssessment

  defp key_process_evidence(overrides \\ %{}) do
    Map.merge(
      %{
        assessed_processes: SecurityAssessment.key_security_processes(),
        account_count: 100,
        reviewed_account_count: 100,
        grant_count: 20,
        approved_grant_count: 20,
        privileged_account_count: 5,
        monitored_privileged_account_count: 5,
        dormant_account_count: 0,
        access_review_cadence_days: 90,
        oldest_access_review_days: 30,
        backup_count: 10,
        restore_tested_backup_count: 10,
        restore_cadence_days: 30,
        last_restore_test_days: 7,
        log_source_count: 12,
        reviewed_log_source_count: 12,
        log_review_cadence_days: 1,
        oldest_unreviewed_log_days: 0,
        end_user_count: 80,
        trained_end_user_count: 80,
        awareness_cadence_days: 365,
        last_awareness_training_days: 60,
        continuity_exercised: true
      },
      overrides
    )
  end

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

  test "risk acceptance expiring today is expired" do
    request = %{
      owner_hash: "owner",
      approver_hash: "manager",
      rationale_hash: "rationale",
      expires_in_days: 0,
      management_approved: true,
      review_scheduled: true
    }

    assert {:ok, result} = SecurityAssessment.accepted_risk(request)
    refute result.accepted
    assert :acceptance_expired in result.gaps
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

  test "penetration engagement is business first" do
    request = %{
      scopes: [:client_side, :server_side, :web_application, :social_engineering],
      perspective: :external,
      permission_hash: "permission",
      contract_hash: "contract",
      tester_skill: 5,
      timebox_hours: 40,
      in_scope_asset_count: 10,
      tested_asset_count: 10,
      legal_review_tester_side: true,
      legal_review_client_side: true,
      rules_of_engagement_defined: true,
      window_defined: true,
      stop_conditions_defined: true,
      data_handling_defined: true,
      escalation_contact_defined: true,
      perimeter_in_scope: true,
      human_subject_safeguards_defined: true
    }

    assert {:ok, result} = SecurityAssessment.penetration_engagement(request)
    assert result.ready_to_run
    assert :post_exploitation in result.phases
    assert result.business_process_first
  end

  test "penetration engagement needs legal review and perimeter" do
    request = %{
      scopes: [:server_side],
      perspective: :external,
      permission_hash: "permission",
      contract_hash: "contract",
      tester_skill: 2,
      timebox_hours: 4,
      in_scope_asset_count: 10,
      tested_asset_count: 3
    }

    assert {:ok, result} = SecurityAssessment.penetration_engagement(request)
    refute result.ready_to_run
    assert :tester_legal_review_missing in result.gaps
    assert :perimeter_out_of_scope in result.gaps
    assert :coverage_incomplete in result.gaps
  end

  test "penetration engagement flags testing outside authorized scope" do
    request = %{
      scopes: [:server_side],
      perspective: :internal,
      permission_hash: "permission",
      contract_hash: "contract",
      tester_skill: 5,
      timebox_hours: 8,
      in_scope_asset_count: 10,
      tested_asset_count: 12,
      legal_review_tester_side: true,
      legal_review_client_side: true,
      rules_of_engagement_defined: true,
      window_defined: true,
      stop_conditions_defined: true,
      data_handling_defined: true,
      escalation_contact_defined: true
    }

    assert {:ok, result} = SecurityAssessment.penetration_engagement(request)
    refute result.ready_to_run
    assert :tested_outside_scope in result.gaps
    assert result.out_of_scope_asset_count == 2
  end

  test "compromise proves susceptibility but failure proves nothing" do
    base = %{
      completed_phases: [:reconnaissance, :scanning, :exploitation],
      validated_finding_count: 3,
      refuted_finding_count: 1,
      tester_skill: 5,
      coverage_percent: 100,
      timebox_sufficient: true
    }

    assert {:ok, hit} = SecurityAssessment.penetration_result(Map.put(base, :compromised, true))
    assert hit.conclusion == :susceptibility_proven
    assert hit.adversary_equivalent_possible
    assert hit.false_positive_elimination_percent == 25

    assert {:ok, miss} =
             SecurityAssessment.penetration_result(%{
               base
               | tester_skill: 1,
                 coverage_percent: 40
             })

    assert miss.conclusion == :inconclusive
    refute miss.failure_proves_secure
    assert :tester_skill_unproven in miss.confounders
    assert :coverage_incomplete in miss.confounders
  end

  test "operations techniques each need authorization" do
    request = %{
      techniques: [:voice_channel_sweep, :discarded_media_search, :social_engineering],
      authorized_techniques: [:voice_channel_sweep],
      sensitive_data_handling_defined: true,
      control_owners_assigned: true
    }

    assert {:ok, result} = SecurityAssessment.operations_evaluation(request)
    refute result.ready
    assert :discarded_media_search in result.unauthorized_techniques
    assert :media_disposal_unreviewed in result.gaps
    assert :human_subject_safeguards_missing in result.gaps
  end

  test "bundled framework amplifies low skill operator" do
    request = %{
      bundled_stages: [:reconnaissance, :scanning, :vulnerability_assessment, :exploitation],
      operator_skill: 1,
      authorized: true
    }

    assert {:ok, result} = SecurityAssessment.framework_capability(request)
    assert result.bundled
    assert result.supervision_required
    assert :supervision_missing in result.gaps
    refute result.capability_alone_proves_competence
  end

  test "knowledge levels map to box testing" do
    assert {:ok, zero} = SecurityAssessment.knowledge_level(%{knowledge_level: :zero})
    assert zero.test_kind == :black_box
    assert zero.consistent

    assert {:ok, full} =
             SecurityAssessment.knowledge_level(%{
               knowledge_level: :full,
               inside_information_provided: true,
               source_access: true
             })

    assert full.test_kind == :white_box

    assert {:ok, contaminated} =
             SecurityAssessment.knowledge_level(%{
               knowledge_level: :zero,
               inside_information_provided: true
             })

    assert :zero_knowledge_contaminated in contaminated.gaps
  end

  test "testing methods combine but keep safeguards" do
    request = %{
      methods: [:black_box, :code_review, :fuzzing, :phishing_campaign],
      authorized: true
    }

    assert {:ok, result} = SecurityAssessment.testing_method_plan(request)
    assert result.usable_independently_or_combined
    assert :phishing_not_defanged in result.gaps
  end

  test "formal code review covers every line" do
    request = %{
      total_line_count: 100,
      reviewed_line_count: 100,
      reviewer_count: 2,
      formal_review: true,
      tool_assisted: true,
      findings_manually_triaged: true,
      unsafe_function_patterns_checked: true,
      compiler_checks_enabled: true
    }

    assert {:ok, result} = SecurityAssessment.code_review(request)
    assert result.coverage_percent == 100
    assert result.gaps == []
    refute result.tool_alone_sufficient
  end

  test "fuzzing crashes need triage" do
    request = %{
      max_input_length: 4096,
      round_count: 100,
      crash_count: 2,
      triaged_crash_count: 1,
      authorized: true,
      lengths_grow_incrementally: true,
      unexpected_inputs_used: true,
      crash_monitoring: true
    }

    assert {:ok, result} = SecurityAssessment.fuzzing_plan(request)
    assert result.black_box
    assert result.crash_indicates_bounds_failure
    assert :crashes_untriaged in result.gaps
  end

  test "web testing joins proxy scanner code and fuzzing" do
    request = %{
      authorized: true,
      interception_proxy_used: true,
      dynamic_scanner_used: true,
      code_analysis_done: true,
      fuzzing_done: true,
      certificate_warning_seen: true,
      proxy_certificate_expected: true,
      hidden_fields_reviewed: true,
      authentication_data_reviewed: true
    }

    assert {:ok, result} = SecurityAssessment.web_application_testing(request)
    assert result.ready
    assert result.certificate_warning_expected_with_proxy
  end

  test "password assessment separates offline and online" do
    request = %{
      attack_types: [:dictionary, :incremental, :rainbow_table, :online_guessing],
      hash_strength: 5,
      authorized: true,
      hashes_obtained_lawfully: true,
      salted_hashes: true,
      dictionary_tuned_to_audience: true,
      rate_limited: true,
      precomputation_still_assessed: true
    }

    assert {:ok, result} = SecurityAssessment.password_assessment_plan(request)
    assert result.ready
    assert result.offline_cracking
    assert result.online_guessing
    refute result.hash_reversible
    assert result.salt_defeats_shared_precomputation
  end

  test "unsalted weak hashes fail password assessment" do
    request = %{
      attack_types: [:brute_force],
      hash_strength: 1,
      authorized: true,
      hashes_obtained_lawfully: true
    }

    assert {:ok, result} = SecurityAssessment.password_assessment_plan(request)
    assert :unsalted_hashes in result.gaps
    assert :hash_strength_low in result.gaps
  end

  test "phishing campaign teaches and never replaces patching" do
    request = %{
      sent_count: 100,
      clicked_count: 12,
      reported_count: 40,
      authorized: true,
      defanged: true,
      mirrors_current_tactics: true,
      teaching_moment_provided: true,
      patching_continues: true
    }

    assert {:ok, result} = SecurityAssessment.phishing_campaign(request)
    assert result.ready
    assert result.click_percent == 12
    assert result.report_percent == 40
    refute result.replaces_patching
  end

  test "security report must drive remediation within capacity" do
    request = %{
      finding_count: 50,
      prioritized_count: 50,
      remediation_capacity_count: 20,
      remediation_defined: true,
      root_cause_included: true,
      owners_assigned: true,
      management_audience_defined: true
    }

    assert {:ok, result} = SecurityAssessment.security_report(request)
    refute result.actionable
    assert :report_volume_exceeds_capacity in result.gaps
    refute result.enumeration_alone_raises_posture
    assert result.goal == :effect_change
  end

  test "root cause analysis prevents repeats" do
    request = %{
      finding_hash: "finding",
      process_hash: "process",
      repeat_count: 3,
      flaw_fixed: true,
      enabling_cause_identified: true,
      process_assessed: true,
      preventive_change_defined: true,
      repeat_pattern_tracked: true,
      audit_process_review_included: true
    }

    assert {:ok, result} = SecurityAssessment.root_cause_analysis(request)
    assert result.complete
    refute result.find_and_fix_alone_sufficient
  end

  test "third party audit measures compliance not security itself" do
    request = %{
      standard_count: 3,
      auditor_hash: "auditor",
      operator_hash: "operator",
      third_party_auditor: true,
      regulatory_audit: true,
      compliance_measured: true,
      data_collection_supported: true,
      noncompliance_questions_answered: true,
      findings_addressed: true
    }

    assert {:ok, result} = SecurityAssessment.security_audit_assessment(request)
    assert result.ready
    assert result.multiple_standards_possible
    refute result.compliance_equals_security
  end

  test "key security processes cover accounts backup logs training continuity" do
    request = %{
      assessed_processes: SecurityAssessment.key_security_processes(),
      restore_tested: true,
      logs_actually_reviewed: true,
      continuity_exercised: true
    }

    assert {:ok, result} = SecurityAssessment.key_security_processes(request)
    assert result.complete
    assert result.coverage_percent == 100
    assert result.missing_processes == []
  end

  test "key process evidence complete for accounts backups logs and training" do
    assert {:ok, result} = SecurityAssessment.key_process_evidence(key_process_evidence())
    assert result.complete
    assert result.coverage_percent == 100
    assert result.gaps == []

    assert result.evidence_coverage == %{
             account_management: 100,
             backup_recovery_verification: 100,
             log_review: 100,
             security_training_awareness: 100
           }
  end

  test "account evidence gaps name review approval privilege dormant and overdue" do
    request =
      key_process_evidence(%{
        reviewed_account_count: 90,
        approved_grant_count: 15,
        monitored_privileged_account_count: 3,
        dormant_account_count: 2,
        oldest_access_review_days: 120
      })

    assert {:ok, result} = SecurityAssessment.key_process_evidence(request)
    refute result.complete
    assert :accounts_unreviewed in result.gaps
    assert :grants_without_documented_approval in result.gaps
    assert :privileged_accounts_unmonitored in result.gaps
    assert :dormant_accounts_present in result.gaps
    assert :access_review_overdue in result.gaps
    assert result.evidence_coverage.account_management == 60
  end

  test "partial restore testing and overdue restore test are gaps" do
    request =
      key_process_evidence(%{restore_tested_backup_count: 7, last_restore_test_days: 45})

    assert {:ok, result} = SecurityAssessment.key_process_evidence(request)
    assert :backups_restore_untested in result.gaps
    assert :restore_test_overdue in result.gaps
    assert result.evidence_coverage.backup_recovery_verification == 70
  end

  test "partial log review past cadence is a gap" do
    request =
      key_process_evidence(%{reviewed_log_source_count: 9, oldest_unreviewed_log_days: 3})

    assert {:ok, result} = SecurityAssessment.key_process_evidence(request)
    assert :log_sources_unreviewed in result.gaps
    assert :log_review_overdue in result.gaps
    assert result.evidence_coverage.log_review == 75
  end

  test "training missing end users and past cadence is a gap" do
    request =
      key_process_evidence(%{
        trained_end_user_count: 60,
        last_awareness_training_days: 400
      })

    assert {:ok, result} = SecurityAssessment.key_process_evidence(request)
    assert :end_users_untrained in result.gaps
    assert :awareness_training_overdue in result.gaps
    assert result.evidence_coverage.security_training_awareness == 75
  end

  test "zero evidence populations stay incomplete" do
    request =
      key_process_evidence(%{
        account_count: 0,
        reviewed_account_count: 0,
        backup_count: 0,
        restore_tested_backup_count: 0,
        log_source_count: 0,
        reviewed_log_source_count: 0,
        end_user_count: 0,
        trained_end_user_count: 0
      })

    assert {:ok, result} = SecurityAssessment.key_process_evidence(request)
    assert :accounts_unreviewed in result.gaps
    assert :backups_restore_untested in result.gaps
    assert :log_sources_unreviewed in result.gaps
    assert :end_users_untrained in result.gaps
    assert result.evidence_coverage.account_management == 0
  end

  test "unassessed processes report missing without evidence gaps" do
    request = key_process_evidence(%{assessed_processes: [:log_review]})

    assert {:ok, result} = SecurityAssessment.key_process_evidence(request)
    assert :key_processes_unassessed in result.gaps
    refute :accounts_unreviewed in result.gaps
    assert result.coverage_percent == 20
  end

  test "invalid key process evidence is rejected" do
    assert {:error, :invalid_request} =
             SecurityAssessment.key_process_evidence(
               key_process_evidence(%{reviewed_account_count: 101})
             )

    assert {:error, :invalid_request} =
             SecurityAssessment.key_process_evidence(
               key_process_evidence(%{log_review_cadence_days: 0})
             )

    assert {:error, :invalid_request} =
             SecurityAssessment.key_process_evidence(
               key_process_evidence(%{assessed_processes: [:unknown]})
             )

    assert {:error, :invalid_request} =
             SecurityAssessment.key_process_evidence(
               key_process_evidence(%{trained_end_user_count: -1})
             )
  end

  test "new catalogs are closed" do
    assert :post_exploitation in SecurityAssessment.penetration_phases()
    assert :social_engineering in SecurityAssessment.penetration_scopes()
    assert :rainbow_table in SecurityAssessment.password_attack_types()
    assert :log_review in SecurityAssessment.key_security_processes()

    assert {:error, :invalid_request} =
             SecurityAssessment.penetration_engagement(%{scopes: [:unknown]})
  end

  test "emulation plan blocks incomplete intelligence profile" do
    request = %{
      mode: :adversary_emulation,
      authorization_hash: "auth-hash",
      adversary_profile_hash: "profile-hash",
      technique_count: 10,
      planned_technique_count: 10,
      objective_count: 2,
      intelligence_led: true,
      objectives_measurable: true,
      scope_defined: true,
      rules_of_engagement_defined: true,
      white_cell_defined: true,
      stop_conditions_defined: true,
      escalation_defined: true,
      real_incident_handling_defined: true,
      infrastructure_validated: true,
      closeout_defined: true
    }

    assert {:ok, result} = SecurityAssessment.adversary_emulation_plan(request)
    refute result.ready_to_run
    refute result.intelligence_profile_complete
    assert :target_context_missing in result.gaps
    assert :adversary_unidentified in result.gaps
    assert :evidence_basis_missing in result.gaps
    assert :ttps_not_extracted in result.gaps
    assert :techniques_unmapped in result.gaps
    assert :profile_not_disseminated in result.gaps
  end

  test "adversary emulation plan requires intelligence, rules and white cell" do
    request = %{
      mode: :adversary_emulation,
      authorization_hash: "auth-hash",
      adversary_profile_hash: "profile-hash",
      technique_count: 10,
      planned_technique_count: 10,
      objective_count: 2,
      intelligence_led: true,
      target_organization_understood: true,
      adversary_identified: true,
      evidence_based: true,
      ttps_extracted: true,
      techniques_mapped: true,
      profile_disseminated: true,
      objectives_measurable: true,
      scope_defined: true,
      rules_of_engagement_defined: true,
      white_cell_defined: true,
      stop_conditions_defined: true,
      escalation_defined: true,
      real_incident_handling_defined: true,
      infrastructure_validated: true,
      closeout_defined: true,
      triggers: [:new_threat_intelligence, :regulatory_requirement],
      trigger_evidence_recorded: true,
      governance_decision_recorded: true,
      trusted_agents_defined: true,
      trusted_agent_updates_defined: true,
      assigned_roles: SecurityAssessment.exercise_roles(),
      coordinator_impartial: true,
      rules_binding_all_parties: true,
      communication_limits_defined: true,
      oversight_group_defined: true,
      backups_recovery_tested: true,
      external_notification_hold_defined: true,
      regulatory_basis_defined: true,
      communication_plan_defined: true,
      pre_exercise_briefing_defined: true,
      daily_sync_defined: true,
      daily_situation_report_defined: true,
      post_exercise_notice_defined: true,
      defender_normal_process_defined: true,
      deconfliction_process_defined: true,
      deconfliction_ledger_defined: true,
      deconfliction_training_completed: true,
      deconfliction_query_limits_defined: true,
      pause_on_real_incident_defined: true,
      blocked_technique_policy_defined: true,
      notification_inject_policy_defined: true,
      infrastructure_baseline_defined: true,
      infrastructure_reputation_checked: true,
      infrastructure_single_use: true,
      provider_permission_verified: true,
      cloud_trust_not_inherited: true,
      infrastructure_redundancy_planned: true,
      domain_categories_checked: true,
      tls_certificates_all_domains: true,
      backend_isolated_behind_redirector: true,
      admin_interfaces_restricted: true,
      callback_cadence_declared: true,
      callback_jitter_declared: true,
      host_consistency_checked: true,
      passive_recon_defined: true,
      active_recon_authorized: true,
      credential_exposure_checked_hash_only: true,
      human_targeting_safeguards_defined: true,
      social_engineering_mode_declared: true,
      recipient_token_hash_only: true,
      report_rate_measured: true,
      sophistication_tier_declared: true,
      expected_indicators_declared: true,
      native_interpreter_chain_monitored: true,
      execution_policy_not_sole_control: true,
      beacon_periodicity_monitored: true,
      session_lifecycle_tracked: true,
      capability_categories_classified: true,
      simulated_exfiltration_separated: true,
      download_execution_separated: true,
      link_destination_verified: true,
      removable_media_denied_by_default: true,
      device_class_change_alerted: true,
      unknown_media_inspected_isolated: true,
      ioc_registry_typed_hash_only: true,
      blue_outcome_recorded: true,
      initial_access_vectors_declared: true,
      initial_access_detection_mapped: true,
      exploitation_justified_as_means: true,
      crash_risk_assessed: true,
      instability_monitoring_defined: true,
      external_exposure_inventoried: true,
      web_upload_execution_blocked: true,
      web_root_integrity_monitored: true,
      authentication_throttling_defined: true,
      common_passwords_blocked: true,
      distributed_auth_failures_detected: true,
      discovery_categories_mapped: true,
      native_tool_context_monitored: true,
      deception_assets_isolated: true,
      account_discovery_monitored: true,
      process_service_baseline_defined: true,
      security_controls_inventory_current: true,
      network_enumeration_monitored: true,
      directory_privilege_queries_monitored: true,
      legacy_remote_management_restricted: true,
      remote_management_changes_monitored: true,
      script_discovery_telemetry_collected: true,
      privilege_paths_mapped: true,
      local_admin_rights_inventoried: true,
      active_session_exposure_reviewed: true,
      nested_group_membership_reviewed: true,
      domain_trust_enumeration_monitored: true,
      privilege_escalation_detection_defined: true,
      privilege_misconfiguration_audit_scheduled: true,
      unquoted_privileged_paths_audited: true,
      privileged_service_permissions_audited: true,
      privileged_task_permissions_audited: true,
      elevation_consent_integrity_monitored: true,
      auto_elevating_binaries_inventoried: true,
      persistence_locations_inventoried: true,
      autostart_baseline_defined: true,
      service_creation_monitored: true,
      scheduled_task_creation_monitored: true,
      run_key_changes_monitored: true,
      startup_folder_changes_monitored: true,
      wmi_subscription_changes_monitored: true,
      persistence_changes_alerted: true,
      persistence_removal_verified: true,
      trusted_binaries_inventoried: true,
      trusted_binary_execution_monitored: true,
      script_host_execution_monitored: true,
      application_allowlist_enforced: true,
      endpoint_telemetry_collected: true,
      alternate_execution_paths_monitored: true,
      compiled_binary_provenance_verified: true,
      environment_keyed_execution_detected: true,
      endpoint_protection_coverage_verified: true,
      internal_mfa_enforced: true,
      cleartext_credential_files_scanned: true,
      unattended_install_residue_removed: true,
      input_capture_indicators_monitored: true,
      password_vault_access_governed: true,
      privileged_credential_rotation_enforced: true,
      credential_memory_protection_enabled: true,
      directory_replication_monitored: true,
      service_account_credentials_hardened: true,
      cleartext_network_authentication_eliminated: true,
      password_hash_storage_hardened: true,
      reusable_credential_reuse_monitored: true,
      local_admin_passwords_unique: true,
      admin_tiering_enforced: true,
      lateral_movement_paths_mapped: true,
      workstation_admin_hops_blocked: true,
      admin_protocol_baseline_defined: true,
      remote_service_creation_monitored: true,
      smb_signing_required: true,
      legacy_name_resolution_disabled: true,
      rogue_authentication_servers_detected: true,
      directory_fanout_alerted: true,
      collection_access_monitored: true,
      screen_capture_monitored: true,
      staging_and_archiving_monitored: true,
      egress_baseline_enforced: true,
      objective_impact_simulated_only: true,
      reveal_audience_limited: true,
      action_log_reconciled_to_rules: true,
      missed_actions_reviewed: true,
      residual_artifact_sweep_completed: true,
      test_artifact_expiry_verified: true,
      case_outcome_classified: true,
      case_detection_layer_mapped: true,
      selective_replay_defined: true,
      report_sections_complete: true,
      findings_classified_people_process_technology: true,
      procedure_coverage_measured: true,
      historical_trend_tracked: true,
      remediation_owner_accepted: true,
      remediation_milestones_dated: true,
      closure_retest_required: true,
      temporary_access_removed_verified: true,
      remediation_retest_scope_defined: true,
      people_process_retest_defined: true,
      retest_cases_mapped_to_techniques: true,
      continuous_simulation_cadence_defined: true,
      endpoint_detection_retested: true,
      network_detection_retested: true,
      monitoring_response_validated: true,
      technique_tests_decomposed: true,
      detection_blind_spots_recorded: true,
      simulation_safety_bounds_defined: true,
      simulation_scenario_catalog_reviewed: true,
      simulation_deployment_model_declared: true,
      simulation_technical_report_ingestible: true,
      simulation_executive_summary_defined: true,
      simulation_results_correlated_with_assessment: true,
      index_coverage_mapped: true,
      index_references_resolved: true,
      adversary_sector_geography_matched: true,
      adversary_intent_opportunity_capability_scored: true,
      indicator_durability_classified: true,
      ttp_levels_decomposed: true,
      tool_technique_links_mapped: true,
      adversary_profile_phases_structured: true,
      attribution_confidence_recorded: true,
      profile_unknowns_marked: true,
      matrix_coverage_layers_separated: true,
      technique_coverage_scored: true,
      scenario_categories_numbered: true,
      scenario_phases_ordered: true,
      scenario_goal_and_intent_defined: true,
      scenario_techniques_sequenced: true,
      scenario_gaps_reviewed: true,
      emulation_plan_reviewed: true,
      execution_manual_reviewed: true,
      lab_environment_configured: true,
      lab_scope_and_rules_acknowledged: true,
      lab_network_mode_selected: true,
      lab_single_interface_authorized: true,
      lab_addresses_unique: true,
      lab_address_inventory_recorded: true,
      lab_connectivity_verified: true,
      default_credentials_rotated: true,
      admin_elevation_reviewed: true,
      remote_access_identity_bound: true,
      tunnel_monitoring_interface_bound: true,
      engagement_scope_defined: true,
      prohibited_actions_defined: true,
      contact_and_comms_defined: true,
      public_exposure_reviewed: true,
      targeted_message_controls_ready: true,
      egress_beacon_detection_ready: true,
      control_tamper_alerting_ready: true,
      isolated_validation_recorded: true,
      callback_tls_profile_reviewed: true,
      callback_certificate_anomaly_checked: true,
      callback_destination_rarity_checked: true,
      callback_transport_inventory_recorded: true,
      beacon_interval_statistics_ready: true,
      beacon_jitter_tolerance_defined: true,
      callback_expiration_guardrail_checked: true,
      client_fingerprint_mismatch_checked: true,
      encoded_staging_entropy_checked: true,
      encoded_field_bounds_defined: true,
      stager_container_inventory_recorded: true,
      stager_content_mismatch_checked: true,
      delivery_chain_correlation_ready: true,
      process_lineage_evidence_required: true,
      agent_session_inventory_recorded: true,
      agent_session_expiry_defined: true,
      callback_evidence_log_recorded: true,
      protection_product_query_monitored: true,
      dns_resolver_configuration_monitored: true,
      dns_resolver_change_alerted: true,
      process_token_integrity_monitored: true,
      token_privilege_enumeration_monitored: true,
      discovery_sequence_correlation_ready: true,
      privilege_check_suite_execution_monitored: true,
      unexpected_elevation_prompt_alerted: true,
      elevation_prompt_decision_logged: true,
      user_hive_autorun_changes_monitored: true,
      machine_hive_autorun_changes_monitored: true,
      scheduled_task_registry_payload_correlated: true,
      persistence_artifact_presence_verified: true,
      technique_pretested_in_isolation: true,
      failed_techniques_documented: true,
      valid_account_lateral_use_monitored: true,
      credential_memory_access_alerted: true,
      pivot_path_session_correlated: true,
      agent_last_seen_freshness_checked: true,
      stale_agent_escalation_defined: true,
      pivot_relay_listener_monitored: true,
      hash_reuse_lateral_auth_alerted: true,
      admin_share_access_monitored: true,
      per_host_discovery_repeated: true,
      timestamped_technique_log_complete: true,
      hardening_variance_mapped: true,
      privileged_group_path_monitored: true,
      outbound_port_surface_enumerated: true,
      egress_probe_sequence_correlated: true,
      archive_creation_before_egress_alerted: true,
      alternative_protocol_egress_monitored: true,
      clipboard_access_monitored: true,
      long_interval_callback_monitored: true,
      dormant_agent_inventory_recorded: true,
      reboot_reactivation_monitored: true,
      machine_hive_custom_key_changes_monitored: true,
      autostart_value_name_masquerade_checked: true,
      compromise_topology_recorded: true,
      assessment_record_hierarchy_defined: true,
      detection_outcome_per_case_recorded: true,
      organization_records_isolated: true,
      reusable_template_preserved: true,
      case_technique_mapped: true,
      case_assets_recorded: true,
      case_timeline_recorded: true,
      expected_detection_layers_recorded: true,
      defensive_response_paired: true,
      detection_time_recorded: true,
      coverage_heatmap_reviewed: true,
      logged_vs_detected_distinguished: true,
      historical_risk_trend_tracked: true,
      layer_performance_compared: true,
      retest_remediation_confirmed: true,
      case_library_reusable: true
    }

    assert {:ok, result} = SecurityAssessment.adversary_emulation_plan(request)
    assert result.ready_to_run
    assert result.planning_complete
    assert result.communication_ready
    assert result.deconfliction_ready
    assert result.infrastructure_ready
    assert result.execution_recon_ready
    assert result.social_engineering_ready
    assert result.delivery_chain_ready
    assert result.delivery_vector_ready
    assert result.initial_access_ready
    assert result.propagation_discovery_ready
    assert result.privilege_escalation_ready
    assert result.persistence_trusted_binary_ready
    assert result.credential_exposure_ready
    assert result.lateral_movement_objective_ready
    assert result.exercise_closure_ready
    assert result.retest_automation_ready
    assert result.threat_intelligence_scenario_ready
    assert result.lab_isolation_engagement_ready
    assert result.callback_stager_detection_ready
    assert result.host_discovery_pivot_evidence_ready
    assert result.pivot_egress_record_closure_ready
    assert result.coverage_reporting_closure_ready
    assert :regulatory_requirement in result.triggers
    assert result.technique_coverage_percent == 100
    assert result.defender_awareness == :blinded
    assert result.intelligence_profile_complete
    assert :purple_team in SecurityAssessment.assessment_modes()
    assert :closeout in SecurityAssessment.emulation_phases()

    assert {:ok, blocked} =
             SecurityAssessment.adversary_emulation_plan(%{
               request
               | intelligence_led: false,
                 white_cell_defined: false,
                 planned_technique_count: 4
             })

    refute blocked.ready_to_run
    assert :intelligence_basis_missing in blocked.gaps
    assert :white_cell_missing in blocked.gaps
    assert :technique_coverage_incomplete in blocked.gaps

    assert {:error, :invalid_request} =
             SecurityAssessment.adversary_emulation_plan(%{request | mode: :unknown})

    assert {:error, :invalid_request} =
             SecurityAssessment.adversary_emulation_plan(%{
               request
               | planned_technique_count: 11
             })
  end

  test "adversary emulation planning gate requires trigger roles and oversight" do
    request = %{
      mode: :adversary_emulation,
      authorization_hash: "auth-hash",
      adversary_profile_hash: "profile-hash",
      technique_count: 4,
      planned_technique_count: 4,
      objective_count: 1,
      intelligence_led: true,
      target_organization_understood: true,
      adversary_identified: true,
      evidence_based: true,
      ttps_extracted: true,
      techniques_mapped: true,
      profile_disseminated: true,
      objectives_measurable: true,
      scope_defined: true,
      rules_of_engagement_defined: true,
      white_cell_defined: true,
      stop_conditions_defined: true,
      escalation_defined: true,
      real_incident_handling_defined: true,
      infrastructure_validated: true,
      closeout_defined: true,
      triggers: [:improvement_validation],
      assigned_roles: [:governance]
    }

    assert {:ok, result} = SecurityAssessment.adversary_emulation_plan(request)
    refute result.ready_to_run
    refute result.planning_complete
    assert :trigger_evidence_missing in result.gaps
    assert :governance_decision_missing in result.gaps
    assert :trusted_agents_missing in result.gaps
    assert :roles_unassigned in result.gaps
    assert :coordinator_not_impartial in result.gaps
    assert :rules_not_binding_all_parties in result.gaps
    assert :oversight_group_missing in result.gaps
    assert :recovery_untested in result.gaps
    assert :external_notification_hold_missing in result.gaps
    assert :prior_finding_unlinked in result.gaps
    assert :new_threat_intelligence in SecurityAssessment.emulation_triggers()

    assert {:error, :invalid_request} =
             SecurityAssessment.adversary_emulation_plan(%{request | triggers: [:unknown]})
  end

  test "emulation plan requires communication deconfliction and infrastructure readiness" do
    request = %{
      mode: :adversary_emulation,
      authorization_hash: "auth-hash",
      adversary_profile_hash: "profile-hash",
      technique_count: 4,
      planned_technique_count: 4,
      objective_count: 1,
      triggers: [:new_threat_intelligence],
      assigned_roles: SecurityAssessment.exercise_roles()
    }

    assert {:ok, result} = SecurityAssessment.adversary_emulation_plan(request)
    refute result.ready_to_run
    refute result.communication_ready
    refute result.deconfliction_ready
    refute result.infrastructure_ready
    assert :communication_plan_missing in result.gaps
    assert :daily_situation_report_missing in result.gaps
    assert :defender_normal_process_missing in result.gaps
    assert :deconfliction_ledger_missing in result.gaps
    assert :deconfliction_query_limits_missing in result.gaps
    assert :pause_on_real_incident_missing in result.gaps
    assert :blocked_technique_policy_missing in result.gaps
    assert :notification_inject_policy_missing in result.gaps
    assert :infrastructure_baseline_missing in result.gaps
    assert :infrastructure_reputation_unchecked in result.gaps
    assert :infrastructure_reuse_risk in result.gaps
    assert :provider_permission_unverified in result.gaps
    assert :cloud_trust_inherited in result.gaps
    assert :infrastructure_redundancy_missing in result.gaps
    assert :domain_categories_unchecked in result.gaps
    assert :tls_coverage_incomplete in result.gaps
    assert :backend_directly_exposed in result.gaps
    assert :admin_interfaces_unrestricted in result.gaps
    assert :callback_cadence_undeclared in result.gaps
    assert :callback_jitter_undeclared in result.gaps
    assert :host_consistency_unchecked in result.gaps
    assert :passive_recon_undefined in result.gaps
    assert :active_recon_unauthorized in result.gaps
    assert :credential_exposure_unchecked in result.gaps
    assert :human_targeting_safeguards_missing in result.gaps
    refute result.execution_recon_ready
    assert :social_engineering_mode_undeclared in result.gaps
    assert :recipient_identity_exposed in result.gaps
    assert :report_rate_unmeasured in result.gaps
    assert :sophistication_tier_undeclared in result.gaps
    assert :expected_indicators_undeclared in result.gaps
    assert :native_interpreter_chain_unmonitored in result.gaps
    assert :execution_policy_sole_control in result.gaps
    assert :beacon_periodicity_unmonitored in result.gaps
    assert :session_lifecycle_untracked in result.gaps
    assert :capability_categories_unclassified in result.gaps
    assert :simulated_exfiltration_mixed in result.gaps
    refute result.social_engineering_ready
    assert :download_execution_mixed in result.gaps
    assert :link_destination_unverified in result.gaps
    assert :removable_media_allowed in result.gaps
    assert :device_class_change_silent in result.gaps
    assert :unknown_media_uninspected in result.gaps
    assert :ioc_registry_untyped in result.gaps
    assert :blue_outcome_unrecorded in result.gaps
    assert :initial_access_vectors_undeclared in result.gaps
    assert :initial_access_detection_unmapped in result.gaps
    assert :exploitation_unjustified in result.gaps
    assert :crash_risk_unassessed in result.gaps
    assert :instability_monitoring_undefined in result.gaps
    assert :external_exposure_uninventoried in result.gaps
    assert :web_upload_execution_allowed in result.gaps
    assert :web_root_integrity_unmonitored in result.gaps
    assert :authentication_throttling_undefined in result.gaps
    assert :common_passwords_allowed in result.gaps
    assert :distributed_auth_failures_undetected in result.gaps
    assert :discovery_categories_unmapped in result.gaps
    assert :native_tool_context_unmonitored in result.gaps
    assert :deception_assets_unisolated in result.gaps
    assert :account_discovery_unmonitored in result.gaps
    assert :process_service_baseline_undefined in result.gaps
    assert :security_controls_inventory_stale in result.gaps
    assert :network_enumeration_unmonitored in result.gaps
    assert :directory_privilege_queries_unmonitored in result.gaps
    assert :legacy_remote_management_unrestricted in result.gaps
    assert :remote_management_changes_unmonitored in result.gaps
    assert :script_discovery_telemetry_missing in result.gaps
    assert :privilege_paths_unmapped in result.gaps
    assert :local_admin_rights_uninventoried in result.gaps
    assert :active_session_exposure_unreviewed in result.gaps
    assert :nested_group_membership_unreviewed in result.gaps
    assert :domain_trust_enumeration_unmonitored in result.gaps
    assert :privilege_escalation_detection_undefined in result.gaps
    assert :privilege_misconfiguration_audit_unscheduled in result.gaps
    assert :unquoted_privileged_paths_unaudited in result.gaps
    assert :privileged_service_permissions_unaudited in result.gaps
    assert :privileged_task_permissions_unaudited in result.gaps
    assert :elevation_consent_integrity_unmonitored in result.gaps
    assert :auto_elevating_binaries_uninventoried in result.gaps
    assert :persistence_locations_uninventoried in result.gaps
    assert :autostart_baseline_undefined in result.gaps
    assert :service_creation_unmonitored in result.gaps
    assert :scheduled_task_creation_unmonitored in result.gaps
    assert :run_key_changes_unmonitored in result.gaps
    assert :startup_folder_changes_unmonitored in result.gaps
    assert :wmi_subscription_changes_unmonitored in result.gaps
    assert :persistence_changes_silent in result.gaps
    assert :persistence_removal_unverified in result.gaps
    assert :trusted_binaries_uninventoried in result.gaps
    assert :trusted_binary_execution_unmonitored in result.gaps
    assert :script_host_execution_unmonitored in result.gaps
    assert :application_allowlist_unenforced in result.gaps
    assert :endpoint_telemetry_missing in result.gaps
    assert :alternate_execution_paths_unmonitored in result.gaps
    assert :compiled_binary_provenance_unverified in result.gaps
    assert :environment_keyed_execution_undetected in result.gaps
    assert :endpoint_protection_coverage_unverified in result.gaps
    assert :internal_mfa_unenforced in result.gaps
    assert :cleartext_credential_files_unscanned in result.gaps
    assert :unattended_install_residue_present in result.gaps
    assert :input_capture_indicators_unmonitored in result.gaps
    assert :password_vault_access_ungoverned in result.gaps
    assert :privileged_credential_rotation_unenforced in result.gaps
    assert :credential_memory_protection_disabled in result.gaps
    assert :directory_replication_unmonitored in result.gaps
    assert :service_account_credentials_weak in result.gaps
    assert :cleartext_network_authentication_present in result.gaps
    assert :password_hash_storage_weak in result.gaps
    assert :reusable_credential_reuse_unmonitored in result.gaps
    assert :local_admin_passwords_shared in result.gaps
    assert :admin_tiering_unenforced in result.gaps
    assert :lateral_movement_paths_unmapped in result.gaps
    assert :workstation_admin_hops_allowed in result.gaps
    assert :admin_protocol_baseline_undefined in result.gaps
    assert :remote_service_creation_unmonitored in result.gaps
    assert :smb_signing_not_required in result.gaps
    assert :legacy_name_resolution_enabled in result.gaps
    assert :rogue_authentication_servers_undetected in result.gaps
    assert :directory_fanout_silent in result.gaps
    assert :collection_access_unmonitored in result.gaps
    assert :screen_capture_unmonitored in result.gaps
    assert :staging_and_archiving_unmonitored in result.gaps
    assert :egress_baseline_unenforced in result.gaps
    assert :objective_impact_not_simulated_only in result.gaps
    assert :reveal_audience_unlimited in result.gaps
    assert :action_log_unreconciled in result.gaps
    assert :missed_actions_unreviewed in result.gaps
    assert :residual_artifacts_unswept in result.gaps
    assert :test_artifact_expiry_unverified in result.gaps
    assert :case_outcome_unclassified in result.gaps
    assert :case_detection_layer_unmapped in result.gaps
    assert :selective_replay_undefined in result.gaps
    assert :report_sections_incomplete in result.gaps
    assert :findings_unclassified in result.gaps
    assert :procedure_coverage_unmeasured in result.gaps
    assert :historical_trend_untracked in result.gaps
    assert :remediation_owner_unaccepted in result.gaps
    assert :remediation_milestones_undated in result.gaps
    assert :closure_retest_not_required in result.gaps
    assert :temporary_access_residue_unverified in result.gaps
    assert :remediation_retest_scope_undefined in result.gaps
    assert :people_process_retest_undefined in result.gaps
    assert :retest_cases_unmapped in result.gaps
    assert :continuous_simulation_cadence_undefined in result.gaps
    assert :endpoint_detection_untested in result.gaps
    assert :network_detection_untested in result.gaps
    assert :monitoring_response_unvalidated in result.gaps
    assert :technique_tests_not_decomposed in result.gaps
    assert :detection_blind_spots_unrecorded in result.gaps
    assert :simulation_safety_bounds_undefined in result.gaps
    assert :simulation_scenario_catalog_unreviewed in result.gaps
    assert :simulation_deployment_model_undeclared in result.gaps
    assert :simulation_technical_report_not_ingestible in result.gaps
    assert :simulation_executive_summary_undefined in result.gaps
    assert :simulation_results_uncorrelated in result.gaps
    assert :index_coverage_unmapped in result.gaps
    assert :index_references_unresolved in result.gaps
    assert :adversary_sector_geography_unmatched in result.gaps
    assert :adversary_intent_opportunity_capability_unscored in result.gaps
    assert :indicator_durability_unclassified in result.gaps
    assert :ttp_levels_not_decomposed in result.gaps
    assert :tool_technique_links_unmapped in result.gaps
    assert :adversary_profile_phases_unstructured in result.gaps
    assert :attribution_confidence_unrecorded in result.gaps
    assert :profile_unknowns_unmarked in result.gaps
    assert :matrix_coverage_layers_not_separated in result.gaps
    assert :technique_coverage_unscored in result.gaps
    assert :scenario_categories_unnumbered in result.gaps
    assert :scenario_phases_unordered in result.gaps
    assert :scenario_goal_and_intent_undefined in result.gaps
    assert :scenario_techniques_unsequenced in result.gaps
    assert :scenario_gaps_unreviewed in result.gaps
    assert :emulation_plan_unreviewed in result.gaps
    assert :execution_manual_unreviewed in result.gaps
    assert :lab_environment_unconfigured in result.gaps
    assert :lab_scope_and_rules_unacknowledged in result.gaps
    assert :lab_network_mode_unselected in result.gaps
    assert :lab_single_interface_unauthorized in result.gaps
    assert :lab_addresses_duplicated in result.gaps
    assert :lab_address_inventory_unrecorded in result.gaps
    assert :lab_connectivity_unverified in result.gaps
    assert :default_credentials_unrotated in result.gaps
    assert :admin_elevation_unreviewed in result.gaps
    assert :remote_access_identity_unbound in result.gaps
    assert :tunnel_monitoring_interface_unbound in result.gaps
    assert :engagement_scope_undefined in result.gaps
    assert :prohibited_actions_undefined in result.gaps
    assert :contact_and_comms_undefined in result.gaps
    assert :public_exposure_unreviewed in result.gaps
    assert :targeted_message_controls_unready in result.gaps
    assert :egress_beacon_detection_unready in result.gaps
    assert :control_tamper_alerting_unready in result.gaps
    assert :isolated_validation_unrecorded in result.gaps
    assert :callback_tls_profile_unreviewed in result.gaps
    assert :callback_certificate_anomaly_unchecked in result.gaps
    assert :callback_destination_rarity_unchecked in result.gaps
    assert :callback_transport_inventory_unrecorded in result.gaps
    assert :beacon_interval_statistics_unready in result.gaps
    assert :beacon_jitter_tolerance_undefined in result.gaps
    assert :callback_expiration_guardrail_unchecked in result.gaps
    assert :client_fingerprint_mismatch_unchecked in result.gaps
    assert :encoded_staging_entropy_unchecked in result.gaps
    assert :encoded_field_bounds_undefined in result.gaps
    assert :stager_container_inventory_unrecorded in result.gaps
    assert :stager_content_mismatch_unchecked in result.gaps
    assert :delivery_chain_correlation_unready in result.gaps
    assert :process_lineage_evidence_not_required in result.gaps
    assert :agent_session_inventory_unrecorded in result.gaps
    assert :agent_session_expiry_undefined in result.gaps
    assert :callback_evidence_log_unrecorded in result.gaps
    assert :protection_product_query_unmonitored in result.gaps
    assert :dns_resolver_configuration_unmonitored in result.gaps
    assert :dns_resolver_changes_silent in result.gaps
    assert :process_token_integrity_unmonitored in result.gaps
    assert :token_privilege_enumeration_unmonitored in result.gaps
    assert :discovery_sequence_correlation_unready in result.gaps
    assert :privilege_check_suite_execution_unmonitored in result.gaps
    assert :unexpected_elevation_prompt_silent in result.gaps
    assert :elevation_prompt_decision_unlogged in result.gaps
    assert :user_hive_autorun_changes_unmonitored in result.gaps
    assert :machine_hive_autorun_changes_unmonitored in result.gaps
    assert :scheduled_task_registry_payload_uncorrelated in result.gaps
    assert :persistence_artifact_presence_unverified in result.gaps
    assert :technique_not_pretested_in_isolation in result.gaps
    assert :failed_techniques_undocumented in result.gaps
    assert :valid_account_lateral_use_unmonitored in result.gaps
    assert :credential_memory_access_silent in result.gaps
    assert :pivot_path_session_uncorrelated in result.gaps
    assert :agent_last_seen_freshness_unchecked in result.gaps
    assert :stale_agent_escalation_undefined in result.gaps
    assert :pivot_relay_listener_unmonitored in result.gaps
    assert :hash_reuse_lateral_auth_silent in result.gaps
    assert :admin_share_access_unmonitored in result.gaps
    assert :per_host_discovery_not_repeated in result.gaps
    assert :timestamped_technique_log_incomplete in result.gaps
    assert :hardening_variance_unmapped in result.gaps
    assert :privileged_group_path_unmonitored in result.gaps
    assert :outbound_port_surface_unenumerated in result.gaps
    assert :egress_probe_sequence_uncorrelated in result.gaps
    assert :archive_creation_before_egress_silent in result.gaps
    assert :alternative_protocol_egress_unmonitored in result.gaps
    assert :clipboard_access_unmonitored in result.gaps
    assert :long_interval_callback_unmonitored in result.gaps
    assert :dormant_agent_inventory_unrecorded in result.gaps
    assert :reboot_reactivation_unmonitored in result.gaps
    assert :machine_hive_custom_key_changes_unmonitored in result.gaps
    assert :autostart_value_name_masquerade_unchecked in result.gaps
    assert :compromise_topology_unrecorded in result.gaps
    assert :assessment_record_hierarchy_undefined in result.gaps
    assert :detection_outcome_per_case_unrecorded in result.gaps
    assert :organization_records_not_isolated in result.gaps
    assert :reusable_template_not_preserved in result.gaps
    assert :case_technique_unmapped in result.gaps
    assert :case_assets_unrecorded in result.gaps
    assert :case_timeline_unrecorded in result.gaps
    assert :expected_detection_layers_unrecorded in result.gaps
    assert :defensive_response_unpaired in result.gaps
    assert :detection_time_unrecorded in result.gaps
    assert :coverage_heatmap_unreviewed in result.gaps
    assert :logged_vs_detected_undistinguished in result.gaps
    assert :historical_risk_trend_untracked in result.gaps
    assert :layer_performance_uncompared in result.gaps
    assert :retest_remediation_unconfirmed in result.gaps
    assert :case_library_not_reusable in result.gaps
    refute result.delivery_chain_ready
    refute result.delivery_vector_ready
    refute result.initial_access_ready
    refute result.propagation_discovery_ready
    refute result.privilege_escalation_ready
    refute result.persistence_trusted_binary_ready
    refute result.credential_exposure_ready
    refute result.lateral_movement_objective_ready
    refute result.exercise_closure_ready
    refute result.retest_automation_ready
    refute result.threat_intelligence_scenario_ready
    refute result.lab_isolation_engagement_ready
    refute result.callback_stager_detection_ready
    refute result.host_discovery_pivot_evidence_ready
    refute result.pivot_egress_record_closure_ready
    refute result.coverage_reporting_closure_ready
  end
end
