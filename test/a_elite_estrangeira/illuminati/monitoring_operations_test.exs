defmodule AEliteEstrangeira.Illuminati.MonitoringOperationsTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.MonitoringOperations

  defp ok!(record) do
    assert {:ok, result} = MonitoringOperations.evaluate(record)
    result
  end

  test "classifies all four detection outcomes" do
    assert MonitoringOperations.classify_outcome(true, true) == :true_positive
    assert MonitoringOperations.classify_outcome(false, false) == :true_negative
    assert MonitoringOperations.classify_outcome(true, false) == :false_positive
    assert MonitoringOperations.classify_outcome(false, true) == :false_negative
  end

  test "missed attack is denied and spurious alert is held" do
    missed = ok!(%{kind: :detection_outcome, alerted: false, malicious: true})
    assert missed.outcome == :false_negative
    assert missed.decision == :deny
    assert :attack_missed in missed.reasons

    spurious = ok!(%{kind: :detection_outcome, alerted: true, malicious: false})
    assert spurious.decision == :hold
    assert :normal_traffic_alerted in spurious.reasons

    clean = ok!(%{kind: :detection_outcome, alerted: true, malicious: true})
    assert clean.decision == :allow
    assert clean.score == 100
  end

  test "outcome metrics are counted with integer percents" do
    metrics =
      MonitoringOperations.outcome_metrics([
        :true_positive,
        :true_positive,
        :true_positive,
        :false_positive,
        :false_negative,
        :true_negative,
        :true_negative,
        :true_negative,
        :true_negative
      ])

    assert metrics.true_positives == 3
    assert metrics.precision_percent == 75
    assert metrics.recall_percent == 75
    assert metrics.false_positive_percent == 20
    assert metrics.false_negative_percent == 25
    assert MonitoringOperations.outcome_metrics([]).precision_percent == nil
  end

  test "signature limits are explicit" do
    good =
      ok!(%{
        kind: :signature,
        pattern_known: true,
        content_inspectable: true,
        direction_matches: true,
        state_matches: true,
        service_matches: true,
        case_normalized: true
      })

    assert good.decision == :allow

    blind =
      ok!(%{
        kind: :signature,
        pattern_known: false,
        encrypted: true,
        polymorphic: true
      })

    assert :pattern_unknown in blind.reasons
    assert :content_uninspectable in blind.reasons
    assert :payload_polymorphic in blind.reasons
    assert blind.decision == :hold
  end

  test "protocol deviation and anomaly open review, not verdict" do
    protocol =
      ok!(%{
        kind: :protocol_behavior,
        model_defined: true,
        deviation_observed: true,
        known_nonstandard: true
      })

    assert :protocol_deviation in protocol.reasons
    assert :nonstandard_implementation_possible in protocol.reasons

    anomaly =
      ok!(%{
        kind: :anomaly,
        baseline_defined: true,
        scope_understood: true,
        deviation_observed: true,
        change_explained: true
      })

    assert anomaly.decision == :allow

    unexplained =
      ok!(%{
        kind: :anomaly,
        baseline_defined: true,
        scope_understood: true,
        deviation_observed: true
      })

    assert :anomaly_unexplained in unexplained.reasons
  end

  test "honeypot interaction is suspect and business purpose denies" do
    internal =
      ok!(%{
        kind: :honeypot,
        placement: :internal,
        interaction_observed: true,
        sources_centralized: true
      })

    assert :decoy_interaction_suspect in internal.reasons
    assert internal.decision == :hold

    ruined = ok!(%{kind: :honeypot, business_purpose: true, sources_centralized: true})
    assert ruined.decision == :deny

    public =
      ok!(%{kind: :honeypot, placement: :public, sources_centralized: true})

    assert :public_decoy_intelligence_unactioned in public.reasons
  end

  test "siem and continuous monitoring require review" do
    siem =
      ok!(%{
        kind: :siem,
        events_consolidated: true,
        review_owner_named: true,
        response_path_defined: true,
        review_current: true
      })

    assert siem.decision == :allow

    ignored = ok!(%{kind: :siem, events_consolidated: true})
    assert :review_owner_absent in ignored.reasons
    assert :response_path_absent in ignored.reasons

    monitoring =
      ok!(%{
        kind: :continuous_monitoring,
        sources_centralized: true,
        metrics_defined: true,
        metrics_watched: true,
        review_current: true
      })

    assert monitoring.decision == :allow
  end

  test "user monitoring requires uniform lawful notice" do
    good =
      ok!(%{
        kind: :user_monitoring,
        uniform: true,
        lawful: true,
        notice_given: true,
        consent_stated: true,
        consequences_stated: true,
        privacy_disclaimed: true
      })

    assert good.decision == :allow

    secret = ok!(%{kind: :user_monitoring, uniform: true, lawful: true})
    assert secret.decision == :deny
    assert :notice_absent in secret.reasons
  end

  test "audit trail records who when where and survives breach" do
    good =
      ok!(%{
        kind: :audit_trail,
        actor_recorded: true,
        date_recorded: true,
        time_recorded: true,
        location_recorded: true,
        centralized: true,
        integrity_protected: true,
        offsite_retained: true,
        available_during_breach: true,
        backup_current: true,
        time_synchronized: true,
        review_scheduled: true,
        review_age_days: 1,
        replicas: 2,
        clock_skew_seconds: 1
      })

    assert good.decision == :allow

    weak = ok!(%{kind: :audit_trail, review_age_days: 30, clock_skew_seconds: 3600})
    assert :logs_not_centralized in weak.reasons
    assert :review_overdue in weak.reasons
    assert :clock_skew_excessive in weak.reasons
    assert :single_log_copy in weak.reasons
  end

  test "incident preparation answers decisions in advance" do
    ready =
      ok!(%{
        kind: :incident_preparation,
        legal_action_decided: true,
        authority_decided: true,
        root_cause_decided: true,
        persistence_decided: true,
        templates_ready: true,
        policy_defined: true,
        interorganization_path_defined: true,
        management_support: true,
        team_selected: true,
        external_contacts_defined: true,
        notification_decided: true,
        containment_strategy_decided: true,
        disaster_recovery_includes_incident_handling: true,
        checklist_current: true,
        emergency_communications_ready: true,
        credentials_escrowed: true,
        escrow_current: true,
        jump_bag_ready: true,
        training_current: true,
        rest_rotation_planned: true,
        privileged_use_planned: true,
        privileged_use_qualified: true
      })

    assert ready.decision == :allow

    unready = ok!(%{kind: :incident_preparation})
    assert length(unready.reasons) == 20
    assert unready.score == 0

    unqualified =
      ok!(%{kind: :incident_preparation, privileged_use_planned: true})

    assert unqualified.decision == :deny
    assert :unqualified_privileged_use in unqualified.reasons
  end

  test "incident log scope follows pivot and exfiltration" do
    ready =
      ok!(%{
        kind: :incident_log_scope,
        origin: :pivoted,
        pivot_suspected: true,
        translation_present: true,
        perimeter_logs_collected: true,
        address_translation_correlated: true,
        connected_systems_enumerated: true,
        exfiltration_destinations_included: true,
        provider_log_package_ready: true,
        historical_lookback_done: true,
        internal_logs_checked: true,
        internal_log_retention_defined: true,
        internal_logs_tuned: true
      })

    assert ready.decision == :allow

    blind = ok!(%{kind: :incident_log_scope, origin: :internal, pivot_suspected: true})
    assert :internal_logs_unchecked in blind.reasons
    assert :connected_systems_not_enumerated in blind.reasons
    assert :historical_lookback_absent in blind.reasons
  end

  test "incident detection triages before changes" do
    ready =
      ok!(%{
        kind: :incident_detection,
        alerted_early: true,
        facts_reviewed: true,
        correct_people_notified: true,
        ticket_tracked: true,
        primary_handler_assigned: true,
        event_classified: true,
        smart_assignment: true,
        witnesses_identified: true,
        statements_captured: true,
        evidence_identified: true,
        reliable_method_applied: true,
        law_enforcement_decided_by_management: true,
        response_mode_decided: true,
        stand_down_qualified: true,
        changes_planned: true,
        clean_backup_before_change: true
      })

    assert ready.decision == :allow

    rushed =
      ok!(%{
        kind: :incident_detection,
        premature_verdict: true,
        changes_planned: true
      })

    assert rushed.decision == :deny
    assert :premature_verdict in rushed.reasons
    assert :primary_handler_absent in rushed.reasons
    assert :modification_before_clean_backup in rushed.reasons
  end

  test "incident containment closes cause and vector" do
    ready =
      ok!(%{
        kind: :incident_containment,
        scope_defined: true,
        area_secured: true,
        forensic_backup_sealed: true,
        evidence_copy_separate: true,
        volatile_capture_decided: true,
        isolation_decision: :host_off_network,
        credential_rotation_done: true,
        legal_privacy_reviewed: true,
        cause_identified: true,
        vector_closed: true,
        neighbor_scan_completed: true,
        vulnerability_scan_completed: true,
        defenses_improved: true,
        return_to_production_planned: true
      })

    assert ready.decision == :allow

    early =
      ok!(%{kind: :incident_containment, return_to_production_planned: true})

    assert early.decision == :deny
    assert :isolation_undecided in early.reasons
    assert :neighbors_unscanned in early.reasons
    assert :return_before_vector_closed in early.reasons
  end

  test "incident reporting runs technical and management tracks" do
    ready =
      ok!(%{
        kind: :incident_reporting,
        technical_report_current: true,
        management_report_current: true,
        reporting_capacity_reserved: true,
        recovery_imminent: true,
        formal_report_ready: true
      })

    assert ready.decision == :allow

    silent = ok!(%{kind: :incident_reporting, recovery_imminent: true})
    assert :management_report_stale in silent.reasons
    assert :formal_report_absent in silent.reasons
  end

  test "incident recovery proves clean return and remediates" do
    ready =
      ok!(%{
        kind: :incident_recovery,
        eradication_complete: true,
        restore_source_known_good: true,
        integrity_diff_clean: true,
        functionality_validated: true,
        owner_approved_return: true,
        return_decided: true,
        recurrence_monitoring: true,
        short_term_remediation_done: true,
        long_term_remediation_planned: true,
        root_cause_addressed: true,
        credential_theft_involved: true,
        second_factor_enforced: true,
        patching_process_improved: true
      })

    assert ready.decision == :allow

    unapproved = ok!(%{kind: :incident_recovery, return_decided: true})
    assert unapproved.decision == :deny
    assert :return_without_owner_approval in unapproved.reasons
    assert :recurrence_unmonitored in unapproved.reasons
  end

  test "incident lessons feed preparation" do
    ready =
      ok!(%{
        kind: :incident_lessons,
        report_reviewed: true,
        dissent_recorded: true,
        blame_free_review: true,
        recommendations_sent_to_management: true,
        follow_up_scheduled: true,
        preparation_updates_defined: true,
        detect_faster_defined: true,
        prevent_defined: true,
        respond_faster_defined: true
      })

    assert ready.decision == :allow

    open = ok!(%{kind: :incident_lessons})
    assert :consensus_and_dissent_absent in open.reasons
    assert :follow_up_unscheduled in open.reasons
    assert :preparation_updates_absent in open.reasons
  end

  test "criminal privacy and termination incidents preserve evidence" do
    criminal =
      ok!(%{
        kind: :incident_type,
        incident_type: :criminal,
        evidence_preserved: true,
        custody_intact: true
      })

    assert criminal.decision == :allow

    broken = ok!(%{kind: :incident_type, incident_type: :criminal})
    assert broken.decision == :deny
    assert :custody_broken in broken.reasons

    termination = ok!(%{kind: :incident_type, incident_type: :termination})
    assert :evidence_not_preserved in termination.reasons

    privacy = ok!(%{kind: :incident_type, incident_type: :privacy})
    assert :privacy_owner_absent in privacy.reasons
  end

  test "forensic policy is decided before collection" do
    ready =
      ok!(%{
        kind: :forensic_policy,
        investigation_goal: :prosecution,
        forensic_policy_defined: true,
        analysis_after_compromise_decided: true,
        in_house_decided: true,
        expectations_set: true,
        response_limits_impact: true,
        investigation_proves_artifacts: true,
        need_to_know_bounded: true,
        rigor_applied: true,
        disclosure_duty_reviewed: true,
        breach_factors_weighed: true
      })

    assert ready.decision == :allow

    destroyed = ok!(%{kind: :forensic_policy, reimage_before_collection: true})
    assert destroyed.decision == :deny
    assert :reimage_before_collection in destroyed.reasons
    assert :forensic_policy_absent in destroyed.reasons
  end

  test "forensic collection follows volatility and hashes" do
    ready =
      ok!(%{
        kind: :forensic_collection,
        collection_forensically_sound: true,
        unnecessary_change_avoided: true,
        volatility_order_followed: true,
        binary_image_taken: true,
        hash_at_acquisition: true,
        hash_after_analysis: true,
        analysis_on_copy: true,
        original_preserved: true
      })

    assert ready.decision == :allow

    open = ok!(%{kind: :forensic_collection})
    assert :volatility_order_ignored in open.reasons
    assert :binary_image_absent in open.reasons
    assert :analysis_on_original in open.reasons
  end

  test "evidence admissibility needs custody and relevance" do
    ready =
      ok!(%{
        kind: :evidence_admissibility,
        evidence_type: :disk_image,
        best_evidence_used: true,
        custody_time_recorded: true,
        custody_location_recorded: true,
        custody_manner_recorded: true,
        custody_controller_named: true,
        tamper_resistant_storage: true,
        custody_attested: true,
        custody_reviewable: true,
        relevance_shown: true,
        reliability_demonstrated: true,
        hash_at_acquisition: true
      })

    assert ready.decision == :allow

    hearsay = ok!(%{kind: :evidence_admissibility, evidence_type: :hearsay})
    assert :hearsay_without_exception in hearsay.reasons
    assert :custody_controller_absent in hearsay.reasons

    record =
      ok!(%{kind: :evidence_admissibility, evidence_type: :business_record})

    refute :hearsay_without_exception in record.reasons
  end

  test "search and seizure needs a documented basis" do
    ready =
      ok!(%{
        kind: :search_seizure,
        seizure_basis: :warrant,
        seizure_basis_documented: true,
        warrant_names_system: true,
        warrant_names_role: true,
        serial_numbers_recorded: true,
        sealed_storage_used: true
      })

    assert ready.decision == :allow

    baseless = ok!(%{kind: :search_seizure})
    assert baseless.decision == :deny
    assert :seizure_without_basis in baseless.reasons
  end

  test "discovery holds inventory and production together" do
    ready =
      ok!(%{
        kind: :discovery,
        legal_hold_applied: true,
        production_timely: true,
        production_format_ready: true,
        electronic_inventory_ready: true,
        relevant_data_findable: true,
        asset_control_tracked: true,
        physical_media_controlled: true,
        recovery_format_readable: true
      })

    assert ready.decision == :allow

    destroyed = ok!(%{kind: :discovery, held_data_destroyed: true})
    assert destroyed.decision == :deny
    assert :legal_hold_data_destroyed in destroyed.reasons
    assert :electronic_inventory_absent in destroyed.reasons
  end

  test "retention ownership and handling protect held data" do
    ready =
      ok!(%{
        kind: :retention_ownership,
        retention_period_defined: true,
        destruction_policy_defined: true,
        custodians_tracked: true,
        ownership_tracked: true
      })

    assert ready.decision == :allow

    held =
      ok!(%{
        kind: :retention_ownership,
        legal_hold_applied: true,
        destruction_on_schedule: true
      })

    assert :held_data_scheduled_for_destruction in held.reasons

    handling =
      ok!(%{
        kind: :evidence_handling,
        privileged_culled: true,
        trade_secrets_culled: true,
        hashes_preserved: true,
        original_timestamps_preserved: true,
        custody_reviewable: true,
        original_preserved: true
      })

    assert handling.decision == :allow

    open = ok!(%{kind: :evidence_handling})
    assert :privileged_not_culled in open.reasons
    assert :hashes_not_preserved in open.reasons
  end

  test "raid fault tolerance needs redundancy and backup" do
    ready =
      ok!(%{
        kind: :raid_fault_tolerance,
        raid_level: :raid6,
        fault_tolerance_claimed: true,
        backup_separate_from_array: true,
        array_monitored: true,
        distributed_parity_present: true,
        double_parity_present: true
      })

    assert ready.decision == :allow

    striped =
      ok!(%{kind: :raid_fault_tolerance, raid_level: :raid0, fault_tolerance_claimed: true})

    assert :fault_tolerance_without_redundancy in striped.reasons
    assert :array_treated_as_backup in striped.reasons
  end

  test "raid levels name mechanism parity and failures" do
    assert MonitoringOperations.raid_profile(:raid0).redundant == false
    assert MonitoringOperations.raid_profile(:raid2).obsolete == true
    assert MonitoringOperations.raid_profile(:raid3).unit == :byte
    assert MonitoringOperations.raid_profile(:raid4).parity == :dedicated
    assert MonitoringOperations.raid_profile(:raid5).parity == :distributed
    assert MonitoringOperations.raid_profile(:raid6).tolerated_failures == 2
    assert MonitoringOperations.raid_profile(:none) == nil

    legacy = ok!(%{kind: :raid_fault_tolerance, raid_level: :raid2})
    assert :obsolete_array_unjustified in legacy.reasons

    ready =
      ok!(%{
        kind: :raid_fault_tolerance,
        raid_level: :raid5,
        fault_tolerance_claimed: true,
        backup_separate_from_array: true,
        array_monitored: true,
        distributed_parity_present: true
      })

    assert ready.decision == :allow
  end

  test "clustering shares load and tolerates node failure" do
    ready =
      ok!(%{
        kind: :server_clustering,
        cluster_mode: :load_sharing,
        node_count: 3,
        single_system_presentation: true,
        load_balanced: true,
        node_failure_tolerated: true,
        degraded_operation_planned: true,
        scalability_planned: true
      })

    assert ready.decision == :allow

    standby = ok!(%{kind: :server_clustering, cluster_mode: :active_passive, node_count: 1})
    assert :standby_presented_as_cluster in standby.reasons
    assert :cluster_too_small in standby.reasons
  end

  test "data redundancy modes keep their own shape" do
    journaling =
      ok!(%{
        kind: :data_redundancy,
        redundancy_mode: :remote_journaling,
        remote_target: true,
        near_real_time: true
      })

    assert journaling.decision == :allow

    duplexing = ok!(%{kind: :data_redundancy, redundancy_mode: :disk_duplexing})
    assert :controller_not_duplicated in duplexing.reasons

    shadowing =
      ok!(%{kind: :data_redundancy, redundancy_mode: :database_shadowing, remote_target: true})

    assert :shadowing_single_store in shadowing.reasons
  end

  test "backup types count restore media and archive bits" do
    assert MonitoringOperations.backup_restore_media(:full, 6) == 1
    assert MonitoringOperations.backup_restore_media(:incremental, 6) == 7
    assert MonitoringOperations.backup_restore_media(:differential, 6) == 2
    assert MonitoringOperations.backup_restore_media(:none, 6) == nil

    base = %{
      kind: :backup_strategy,
      backup_frequency_defined: true,
      offsite_stored: true,
      delivery_guaranteed: true,
      restore_owner_named: true,
      vital_records_covered: true,
      physical_copies_duplicated: true,
      within_maximum_downtime: true
    }

    incremental =
      ok!(
        Map.merge(base, %{
          backup_type: :incremental,
          archive_bits_cleared: true,
          restore_chain_complete: true
        })
      )

    assert incremental.decision == :allow

    differential =
      ok!(Map.merge(base, %{backup_type: :differential, archive_bits_preserved: true}))

    assert differential.decision == :allow

    none = ok!(%{kind: :backup_strategy, backup_type: :none})
    assert none.decision == :deny
    assert :no_backup_no_recovery in none.reasons
    assert :backup_not_offsite in none.reasons
  end

  test "continuity plans sustain critical functions" do
    coop =
      ok!(%{
        kind: :continuity_plan,
        plan_type: :continuity_of_operations,
        mission_critical_identified: true,
        risk_analysis_feeds_plan: true,
        business_as_usual_defined: true,
        alternate_site_ready: true,
        sustained_operation_planned: true,
        sustained_days: 30
      })

    assert coop.decision == :allow

    short =
      ok!(%{kind: :continuity_plan, plan_type: :continuity_of_operations, sustained_days: 7})

    assert :sustained_operation_short in short.reasons
    assert :alternate_site_unready in short.reasons
  end

  test "continuity risk is treated at an acceptable level" do
    ready =
      ok!(%{
        kind: :continuity_risk,
        risk_treatment: :reduce,
        threat_assessed: true,
        vulnerability_assessed: true,
        impact_assessed: true,
        people_processes_technology_covered: true,
        acceptable_level_defined: true,
        treatment_owner_named: true
      })

    assert ready.decision == :allow

    open = ok!(%{kind: :continuity_risk})
    assert :risk_treatment_undecided in open.reasons
    assert :acceptable_risk_undefined in open.reasons
  end

  test "threat assessment prioritizes every category" do
    ready =
      ok!(%{
        kind: :threat_vulnerability_assessment,
        threat_categories: [:natural, :human, :technology, :infrastructure],
        natural_threats_identified: true,
        human_threats_identified: true,
        technology_threats_identified: true,
        infrastructure_threats_identified: true,
        threat_sources_identified: true,
        likelihood_assessed: true,
        vulnerability_by_source_assessed: true,
        threats_prioritized: true
      })

    assert ready.decision == :allow

    partial =
      ok!(%{kind: :threat_vulnerability_assessment, threat_categories: [:natural]})

    assert :threat_categories_incomplete in partial.reasons
    assert :threats_unprioritized in partial.reasons
  end

  test "impact analysis ranks critical functions with executives" do
    ready =
      ok!(%{
        kind: :business_impact_analysis,
        critical_functions_identified: true,
        tolerable_impact_defined: true,
        outage_effect_over_time_assessed: true,
        function_priorities_ranked: true,
        recovery_time_frame_defined: true,
        resource_requirements_defined: true,
        executive_agreement: true,
        cash_flow_impact_assessed: true,
        service_impact_assessed: true,
        data_loss_impact_assessed: true,
        mitigation_side_effects_assessed: true,
        impact_analysis_refreshed_on_change: true,
        risk_analysis_feeds_plan: true
      })

    assert ready.decision == :allow

    open = ok!(%{kind: :business_impact_analysis})
    assert :critical_functions_unidentified in open.reasons
    assert :impact_without_executive_agreement in open.reasons
  end

  test "recovery objectives fit inside tolerable downtime" do
    assert MonitoringOperations.maximum_tolerable_downtime(240, 120) == 360
    assert MonitoringOperations.maximum_tolerable_downtime(-1, 120) == nil

    window = MonitoringOperations.recovery_window(480, 240, 120)
    assert window.required_minutes == 360
    assert window.slack_minutes == 120
    assert window.fits
    assert window.tier == :same_day
    assert MonitoringOperations.recovery_tier(0) == :immediate
    assert MonitoringOperations.recovery_tier(240) == :quick
    assert MonitoringOperations.recovery_tier(1440) == :one_day
    assert MonitoringOperations.recovery_tier(4320) == :three_day
    assert MonitoringOperations.recovery_tier(4321) == :extended

    ready =
      ok!(%{
        kind: :recovery_objectives,
        mtd_minutes: 480,
        rto_minutes: 240,
        wrt_minutes: 120,
        rpo_minutes: 60,
        backup_interval_minutes: 30,
        backup_interval_within_rpo: true,
        contingent_work_recovery_planned: true,
        recovery_cost_balanced: true,
        resource_requirements_defined: true
      })

    assert ready.decision == :allow

    over =
      ok!(%{
        kind: :recovery_objectives,
        mtd_minutes: 240,
        rto_minutes: 240,
        wrt_minutes: 120,
        rpo_minutes: 60,
        backup_interval_minutes: 1440
      })

    assert over.decision == :deny
    assert :recovery_window_exceeds_tolerable_downtime in over.reasons
    assert :backup_interval_exceeds_recovery_point in over.reasons
  end

  test "recovery strategy names site teams and approval" do
    assert MonitoringOperations.site_strategy_profile(:hot).response == :immediate
    assert MonitoringOperations.site_strategy_profile(:cold).equipped == false
    assert MonitoringOperations.site_strategy_profile(:reciprocal).shared_event_risk
    assert MonitoringOperations.site_strategy_profile(:none) == nil

    ready =
      ok!(%{
        kind: :recovery_strategy,
        site_strategy: :warm,
        mtd_minutes: 480,
        site_response_minutes: 240,
        space_needs_defined: true,
        equipment_needs_defined: true,
        contingent_operations_planned: true,
        backup_arranged: true,
        vital_records_covered: true,
        vendor_agreements_ready: true,
        declaration_procedure_defined: true,
        notification_procedure_defined: true,
        emergency_center_defined: true,
        senior_management_approval: true,
        executive_team_named: true,
        management_team_named: true,
        response_teams_named: true,
        business_units_represented: true
      })

    assert ready.decision == :allow

    cold =
      ok!(%{kind: :recovery_strategy, site_strategy: :cold, mtd_minutes: 240})

    assert cold.decision == :deny
    assert :cold_site_for_fast_function in cold.reasons
    assert :recovery_without_backup in cold.reasons
    assert :plan_without_senior_approval in cold.reasons
  end

  test "exercises prove only what they execute" do
    assert MonitoringOperations.exercise_profile(:checklist).depth == 1
    assert MonitoringOperations.exercise_profile(:tabletop).scenario_driven
    assert MonitoringOperations.exercise_profile(:parallel).primary_stays_live
    assert MonitoringOperations.exercise_profile(:full_interruption).proves_failover
    assert MonitoringOperations.exercise_profile(:none) == nil

    ready =
      ok!(%{
        kind: :continuity_exercise,
        exercise_type: :full_interruption,
        plan_validated: true,
        periodic_review_scheduled: true,
        change_triggered_review: true,
        exercise_findings_fixed: true,
        impact_analysis_refreshed_on_change: true,
        alternate_site_training: true,
        emergency_power_training: true,
        restorative_backup_training: true,
        trained_substitutes_available: true
      })

    assert ready.decision == :allow

    paper =
      ok!(%{kind: :continuity_exercise, exercise_type: :checklist, plan_validated: true})

    assert :paper_exercise_claimed_as_proof in paper.reasons
    assert :no_trained_substitutes in paper.reasons
  end

  test "invalid records are rejected" do
    assert MonitoringOperations.evaluate(%{kind: :unknown}) == {:error, :invalid_request}

    assert MonitoringOperations.evaluate(%{kind: :siem, review_current: "yes"}) ==
             {:error, :invalid_request}

    assert MonitoringOperations.evaluate(%{
             kind: :incident_containment,
             isolation_decision: :guess
           }) == {:error, :invalid_request}

    assert MonitoringOperations.evaluate(%{kind: :backup_strategy, backup_type: :guess}) ==
             {:error, :invalid_request}

    assert MonitoringOperations.evaluate(%{
             kind: :recovery_strategy,
             site_strategy: :guess
           }) == {:error, :invalid_request}

    assert MonitoringOperations.evaluate(%{
             kind: :threat_vulnerability_assessment,
             threat_categories: [:guess]
           }) == {:error, :invalid_request}

    assert MonitoringOperations.evaluate(%{kind: :recovery_objectives, mtd_minutes: -1}) ==
             {:error, :invalid_request}

    assert MonitoringOperations.evaluate("nope") == {:error, :invalid_request}
  end
end
