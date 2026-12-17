defmodule AEliteEstrangeira.Illuminati.MonitoringOperations do
  @moduledoc """
  Deterministic detection, monitoring, audit trail and
  incident preparation decision.

  Detection outcomes are named exactly. An alert on a
  real attack is a true positive, silence on normal
  traffic is a true negative, an alert on normal traffic
  is a false positive and silence on attack traffic is a
  false negative. Effectiveness raises true positives and
  true negatives and lowers false positives and false
  negatives, and a missed attack weighs more than a
  spurious alert, so false negatives are never traded
  away silently for a quieter console. Precision, recall
  and error rates are measured from counted outcomes,
  never estimated.

  Signature matching alerts when a known pattern is
  recognized. It is a denylist: strong for known stable
  exploits, weak against new or custom techniques,
  polymorphic payloads that change shape as they spread
  and encrypted traffic that cannot be inspected.
  Uninspectable content is inconclusive, never benign,
  and absence of a match proves nothing on its own.

  Protocol behavior models expected usage from the
  protocol specification and alerts on nonstandard use,
  such as contradictory transport flags where a defined
  handshake belongs. Complex protocols, nonstandard
  implementations and changing use produce false
  positives, so a deviation is evidence to review, and
  a known nonstandard implementation lowers confidence
  instead of being silently whitelisted.

  Anomaly detection models expected behavior and alerts
  on departure from it. Anomalous is not evil: a new
  application, a new user or a legitimate change can
  depart from baseline. An anomaly alone opens review,
  never a verdict, and it fits small well understood
  scopes and narrow high risk cases best.

  A honeypot serves no legitimate business purpose, so
  any interaction is suspect: at best a misconfiguration,
  more likely reconnaissance or malice, with an
  exceptionally low false positive rate. Public facing
  decoys mostly collect unsophisticated automated probing
  at high handling cost; internal decoys catch advanced
  adversaries after compromise and carry the higher
  value. A decoy complements production protection and
  never replaces it, and its intelligence is worthless
  unless someone acts on it.

  Detection without response does not raise posture.
  Consolidated events must actually be reviewed by a
  person, a tool or both, with a named owner and a
  response path; consolidating data only to ignore it
  more efficiently is a finding, not a control.
  Monitoring is continuous: systems, applications and
  users, network and log data gathered and reviewed,
  effectiveness metrics defined in planning and watched
  in operation. Collection without review is not
  monitoring.

  User monitoring is consistent, uniform and lawful.
  Users are informed before monitoring, by logon banner
  or equivalent notice stating consent by logging on,
  the consequences of unlawful activity and that no
  privacy in monitored communications is guaranteed.
  Selective or secret monitoring outside that notice is
  denied.

  Audit logs are critical to investigation and are
  centralized before an attacker can clear or alter
  local copies. Logging levels are raised enough to
  reconstruct events, storage is central and protected,
  and a reliable time source keeps correlation honest:
  wrong clocks make reconstruction fail. Audit trails
  are reviewed on a policy schedule, with tooling to
  reduce volume, because unreviewed collection is
  useless and regular review is what makes the record
  defensible. Each transaction records who acted, the
  date, the time and the location or workstation used.
  Audit information is protected at the level of the
  system it describes, retained and protected off site,
  integrity protected, and available even during a
  breach. Central copies are backed up, replicated to
  more than one destination in critical environments,
  and integrity is verified, because no log means no
  audit.

  Incidents are inevitable. Residual risk was accepted
  as non zero, so loss of confidentiality, integrity or
  availability is anticipated, and response is a matter
  of when, not if. Response runs under high stakes and
  pressure where mistakes and inaction both cost, so
  decisions are made in advance and routine actions are
  rote. Preparation answers, in writing, whether legal
  action is generally pursued, what responders may do
  without approval, whether root cause is understood or
  the system is simply reimaged, and whether an attacker
  may be allowed to persist for intelligence. Data
  gathering templates exist before they are needed.

  Incident types are prepared by ramification, not by
  exhaustive list. Where an incident can end in
  termination, evidence is preserved well enough to
  defend the action. Criminal involvement arrives as
  victim, as network used to perpetrate crime by an
  external or internal actor, or as accused organization;
  in every posture evidence handling is key and proof
  demands solid integrity around collection and custody.
  Privacy violations arrive as organizational misuse of
  data beyond what was anticipated or as individual abuse
  of customer confidential data, and both are incidents
  with owners, not footnotes. Counts stay integers.

  Incident handling runs eight stages in order:
  preparation, identification, containment,
  eradication, reporting, recovery, remediation and
  lessons. Skipping a stage weakens the whole
  handling, and each stage is adapted to the
  organization before an incident, never improvised
  during one. Preparation also settles policy inside
  the organization and toward other organizations,
  management support, team selection for work under
  pressure, external legal and authority contacts,
  notification, and whether to contain and clean or
  observe and collect. Disaster recovery planning
  includes incident handling. Checklists, emergency
  communications, training, rest rotation for worn
  responders and a ready response kit are operational
  readiness, not paperwork. Emergency privileged
  credentials sit in controlled escrow, kept current,
  and only a qualified person may use them, with the
  changes communicated.

  An external actor is hard to attribute, and weak
  attribution does not make perimeter logs useless:
  they still support a provider package. Scope covers
  every system that may have connected to every
  offending address and every destination where data
  may have been deposited, with address translation
  correlated where the architecture uses it. History
  for those addresses is reviewed to learn whether
  earlier detection was possible. An external actor
  who compromises an internal system then operates as
  an insider, and an insider is handled the same way,
  so suspected pivot makes internal host and network
  logs mandatory. Internal logs are retained and
  tuned for internal to internal traffic, which
  perimeter-only designs leave weakly detected.

  Detection alerts early without a premature verdict.
  Repeated false alarms destroy credibility, so facts
  are reviewed, the correct people are notified, the
  case is tracked in the existing ticket path and a
  primary handler owns it. An event is a measurable
  occurrence; an incident is a malicious event, and
  the classification is explicit. Assignments are
  specific, measurable, achievable, realistic and
  timed, with evidence and documentation duties.
  Witnesses and evidence are identified while memory
  is fresh, method is reliable and applied reliably,
  authority involvement is decided by management
  under policy, and the response mode is chosen
  before changes. Changing a system before a clean
  binary backup exists is denied.

  Containment stabilizes without making things worse,
  inside law and privacy limits. The area is secured,
  a forensic copy is sealed before alteration, the
  evidence copy stays separate from the analysis copy
  and volatile capture is decided explicitly. The
  isolation choice is named: host off network,
  network off internet, power off or monitored, and
  compromised credentials are rotated. Eradication
  closes the cause and the vector, not only the
  symptom, scans neighbors because one compromise
  suggests more, scans for vulnerabilities and
  improves defenses on a now known target. Returning
  to production before the vector is closed is
  denied. Reporting runs from detection through
  every stage on two tracks, technical and
  management, with capacity reserved for both, and
  formalizes before recovery.

  Recovery proves the restore did not bring the
  compromise back: eradication complete, a known good
  restore source, a clean integrity difference,
  validated function and the system owner approving
  the return, with responders advising. Recurrence
  is actively monitored, because incomplete
  eradication or an open vector reinfects.
  Remediation starts during the incident with short
  term fixes and continues after it under root cause:
  stolen credentials lead to a second factor on
  sensitive access and a better patching process, not
  only a repaired host. Lessons are written, reviewed
  by those involved, and closed by consensus or by
  recorded dissent attached to the record, without
  personal blame. Recommendations reach management,
  a follow-up is scheduled, and the answers to
  detecting faster, preventing the attack elements
  and responding faster and more completely feed
  preparation for the next incident.

  Investigations and forensics are decided before they
  are needed. Policy answers in advance whether analysis
  follows a potential compromise, whether it runs in
  house, and whether the goal is root cause, prosecution,
  civil litigation, regulatory duty or internal review.
  Reimaging or rebuilding before collection destroys the
  chance to learn scope and cause, so destruction before
  collection is denied. Response limits operational
  impact now; investigation proves what happened with
  artifacts that may reach a legal forum. Need to know
  bounds who is informed. Disclosure can be compelled by
  industry, public safety, shareholder and regulatory
  duties, and breach disclosure weighs data type,
  jurisdiction, citizen impact and mitigating encryption.

  Collection is forensically sound: unnecessary change
  is avoided, acquisition follows volatility with memory
  before disk, binary images capture deleted data that
  file copies miss, hashes at acquisition and after
  prove the image did not change, and analysis runs on
  copies while the original stays preserved. Evidence is
  named by type: physical, direct, circumstantial and
  expert testimony, documentary and corroborating proof,
  and hearsay that is generally inadmissible unless an
  exception such as routinely kept business records
  applies; disk and memory images stand as duplicates.
  Best evidence is preferred over secondary copies.
  Chain of custody documents time, location, manner and
  the controlling individual, uses tamper resistant
  storage, collects attestation and stays reviewable;
  hashing proves integrity, custody speaks to
  authenticity, relevance is required and reliability
  is demonstrated rather than asserted.

  Search and seizure needs a basis: consent, arrest
  with property in plain sight, explicit employment
  policy, subpoena or a warrant naming the system and
  its role. Seizure without basis is denied. Discovery
  exchanges relevant evidence before trial; electronic
  discovery adds legal hold, timely production in the
  requested format, electronic inventory, asset control
  over physical media and recovery that can read old
  formats. Destroying held data is denied. Retention
  and destruction policies decide what exists, custodians
  and ownership are tracked, privileged material is
  culled, and handling preserves hashes and original
  timestamps under custody. Disk fault tolerance is
  named by level: mirroring and parity survive disk
  failure, striping alone does not, and no array
  replaces backup against other failures. Striping
  spreads data for performance with no redundancy.
  Mirroring duplicates every disk one to one at double
  capacity cost. Bit interleaving with error correction
  is obsolete and needs justification. Dedicated parity
  serves byte level and block level striping, while
  distributed parity stripes parity with the data, and
  double distributed parity survives two disk failures.

  Server clustering presents many servers as one
  system, balances load across nodes and keeps serving
  at reduced performance when a node fails. Redundant
  servers standing passive are not a cluster. Data
  redundancy is named by mode: batch vaulting to a
  remote server, near real time remote journaling,
  shadowing onto multiple remote stores, and duplexing
  that duplicates the controller rather than the disk.

  Backup strategy is named by type. A full backup
  copies everything, clears archive bits and restores
  from one medium. An incremental backup copies what
  changed since the last full or incremental backup,
  clears archive bits and restores through the whole
  chain. A differential backup copies what changed
  since the last full backup, leaves archive bits set,
  grows through the week and restores from two media.
  Mirroring is the real time extreme. Without backup
  there is no recovery: frequency, off site location
  and delivery availability decide whether recovery
  fits the maximum allowable downtime, and a named
  owner performs the restore.

  Continuity planning keeps the business viable, not
  only its systems. Disaster recovery is the short term
  response restoring critical systems and data at an
  alternate site; business continuity is the long term
  recovery back to business as usual, and recovery is
  complete only when normal processes resume. Plans are
  named by purpose: business continuity, business
  resumption, continuity of operations sustaining
  essential functions at an alternate site, information
  technology contingency, crisis communications, cyber
  incident response, disaster recovery and occupant
  emergency. Continuity risk is assessed across people,
  processes and technology through threat, vulnerability
  and impact, then avoided, accepted, transferred or
  reduced at an acceptable level.

  Impact analysis starts from threats. Natural, human,
  technology and infrastructure threats are named with
  their sources, likelihood and vulnerability, then
  prioritized before recovery money is spent. Critical
  functions are those whose loss threatens life, stops
  the mission, breaks cash flow or service, destroys
  data irretrievably or brings public discredit. The
  analysis fixes function priority, tolerable impact,
  recovery time frame and resource requirements, with
  executive agreement on cost tradeoffs, and repeats
  when processes or technology change. It is narrower
  than risk analysis and builds on it.

  Recovery objectives are arithmetic. Maximum tolerable
  downtime is the point of no return for a function.
  Recovery time objective restores systems enough to
  begin recovery work; work recovery time restores data
  and contingent work until normal operation resumes.
  Their sum must fit inside tolerable downtime.
  Recovery point objective bounds acceptable data loss
  and therefore backup frequency. Recovering faster
  than the impact warrants wastes prevention and
  recovery cost; recovering slower crosses tolerable
  downtime. Immediate, quick, same day, one day, three
  day and extended tiers name the time frame honestly.

  Recovery strategy follows the objectives. Space,
  equipment, contingent operations, vital records,
  vendor help, declaration and notification are planned
  before disruption. No backup means no recovery.
  Senior management approves and resources the plan;
  executive, management and response teams cover the
  business units, command and each critical function.
  Site strategy is named: no recovery by decision,
  self service, reciprocal agreement, hot, warm, cold,
  hybrid, multiple processing or mobile. A reciprocal
  partner hit by the same event, a cold shell for an
  immediate function and a mobile site beyond its
  response window are mismatches, not strategies.

  A plan is exercised or it is paper. Checklist review,
  structured walkthrough, tabletop simulation, parallel
  recovery and full interruption prove increasing
  amounts, and full interruption is the only proof of
  actual failover. Reviews repeat on schedule and after
  process, infrastructure or function changes, with
  impact analysis refreshed. Training covers alternate
  site operation, emergency power and restorative
  backup for enough staff that absence does not break
  recovery.
  """

  @kinds [
    :detection_outcome,
    :signature,
    :protocol_behavior,
    :anomaly,
    :honeypot,
    :siem,
    :continuous_monitoring,
    :user_monitoring,
    :audit_trail,
    :incident_preparation,
    :incident_type,
    :incident_log_scope,
    :incident_detection,
    :incident_containment,
    :incident_reporting,
    :incident_recovery,
    :incident_lessons,
    :forensic_policy,
    :forensic_collection,
    :evidence_admissibility,
    :search_seizure,
    :discovery,
    :retention_ownership,
    :evidence_handling,
    :raid_fault_tolerance,
    :server_clustering,
    :data_redundancy,
    :backup_strategy,
    :continuity_plan,
    :continuity_risk,
    :threat_vulnerability_assessment,
    :business_impact_analysis,
    :recovery_objectives,
    :recovery_strategy,
    :continuity_exercise
  ]
  @investigation_goals [:root_cause, :prosecution, :civil, :regulatory, :internal]
  @evidence_types [
    :physical,
    :direct_testimony,
    :circumstantial_testimony,
    :expert_testimony,
    :documentary,
    :corroborating,
    :hearsay,
    :business_record,
    :disk_image
  ]
  @seizure_bases [:consent, :arrest_plain_sight, :employment_policy, :subpoena, :warrant, :none]
  @raid_levels [:raid0, :raid1, :raid2, :raid3, :raid4, :raid5, :raid6, :raid10, :none]
  @cluster_modes [:load_sharing, :active_passive, :none]
  @redundancy_modes [
    :electronic_vaulting,
    :remote_journaling,
    :database_shadowing,
    :disk_duplexing,
    :none
  ]
  @backup_types [:full, :incremental, :differential, :mirroring, :none]
  @plan_types [
    :business_continuity,
    :business_resumption,
    :continuity_of_operations,
    :it_contingency,
    :crisis_communications,
    :cyber_incident_response,
    :disaster_recovery,
    :occupant_emergency,
    :none
  ]
  @risk_treatments [:avoid, :accept, :transfer, :reduce, :none]
  @threat_categories [:natural, :human, :technology, :infrastructure]
  @site_strategies [
    :no_recovery,
    :self_service,
    :reciprocal,
    :hot,
    :warm,
    :cold,
    :hybrid,
    :multiple_processing,
    :mobile,
    :none
  ]
  @exercise_types [:checklist, :walkthrough, :tabletop, :parallel, :full_interruption, :none]
  @placements [:public, :internal]
  @incident_types [:criminal, :privacy, :termination, :operational]
  @origins [:external, :internal, :pivoted, :unknown]
  @isolation_decisions [
    :host_off_network,
    :network_off_internet,
    :power_off,
    :monitored,
    :undecided
  ]
  @severities [:low, :medium, :high, :critical]
  @boolean_fields [
    :alerted,
    :malicious,
    :pattern_known,
    :content_inspectable,
    :encrypted,
    :polymorphic,
    :direction_matches,
    :state_matches,
    :service_matches,
    :case_normalized,
    :model_defined,
    :deviation_observed,
    :known_nonstandard,
    :baseline_defined,
    :scope_understood,
    :change_explained,
    :interaction_observed,
    :business_purpose,
    :intelligence_actioned,
    :events_consolidated,
    :review_owner_named,
    :response_path_defined,
    :review_current,
    :sources_centralized,
    :metrics_defined,
    :metrics_watched,
    :uniform,
    :lawful,
    :notice_given,
    :consent_stated,
    :consequences_stated,
    :privacy_disclaimed,
    :actor_recorded,
    :date_recorded,
    :time_recorded,
    :location_recorded,
    :centralized,
    :integrity_protected,
    :offsite_retained,
    :available_during_breach,
    :backup_current,
    :time_synchronized,
    :review_scheduled,
    :legal_action_decided,
    :authority_decided,
    :root_cause_decided,
    :persistence_decided,
    :templates_ready,
    :evidence_preserved,
    :custody_intact,
    :policy_defined,
    :interorganization_path_defined,
    :management_support,
    :team_selected,
    :external_contacts_defined,
    :notification_decided,
    :containment_strategy_decided,
    :disaster_recovery_includes_incident_handling,
    :checklist_current,
    :emergency_communications_ready,
    :credentials_escrowed,
    :escrow_current,
    :jump_bag_ready,
    :training_current,
    :rest_rotation_planned,
    :privileged_use_planned,
    :privileged_use_qualified,
    :pivot_suspected,
    :translation_present,
    :perimeter_logs_collected,
    :address_translation_correlated,
    :connected_systems_enumerated,
    :exfiltration_destinations_included,
    :provider_log_package_ready,
    :historical_lookback_done,
    :internal_logs_checked,
    :internal_log_retention_defined,
    :internal_logs_tuned,
    :alerted_early,
    :facts_reviewed,
    :premature_verdict,
    :correct_people_notified,
    :ticket_tracked,
    :primary_handler_assigned,
    :event_classified,
    :smart_assignment,
    :witnesses_identified,
    :statements_captured,
    :evidence_identified,
    :reliable_method_applied,
    :law_enforcement_decided_by_management,
    :response_mode_decided,
    :changes_planned,
    :clean_backup_before_change,
    :stand_down_qualified,
    :area_secured,
    :forensic_backup_sealed,
    :evidence_copy_separate,
    :volatile_capture_decided,
    :credential_rotation_done,
    :cause_identified,
    :vector_closed,
    :neighbor_scan_completed,
    :vulnerability_scan_completed,
    :defenses_improved,
    :return_to_production_planned,
    :legal_privacy_reviewed,
    :scope_defined,
    :technical_report_current,
    :management_report_current,
    :reporting_capacity_reserved,
    :formal_report_ready,
    :recovery_imminent,
    :eradication_complete,
    :restore_source_known_good,
    :integrity_diff_clean,
    :owner_approved_return,
    :recurrence_monitoring,
    :functionality_validated,
    :return_decided,
    :short_term_remediation_done,
    :long_term_remediation_planned,
    :root_cause_addressed,
    :credential_theft_involved,
    :second_factor_enforced,
    :patching_process_improved,
    :report_reviewed,
    :consensus_reached,
    :dissent_recorded,
    :recommendations_sent_to_management,
    :follow_up_scheduled,
    :preparation_updates_defined,
    :detect_faster_defined,
    :prevent_defined,
    :respond_faster_defined,
    :blame_free_review,
    :analysis_after_compromise_decided,
    :analysis_on_copy,
    :array_monitored,
    :asset_control_tracked,
    :backup_separate_from_array,
    :best_evidence_used,
    :binary_image_taken,
    :breach_factors_weighed,
    :collection_forensically_sound,
    :custodians_tracked,
    :custody_attested,
    :custody_controller_named,
    :custody_location_recorded,
    :custody_manner_recorded,
    :custody_reviewable,
    :custody_time_recorded,
    :destruction_on_schedule,
    :destruction_policy_defined,
    :disclosure_duty_reviewed,
    :electronic_inventory_ready,
    :expectations_set,
    :fault_tolerance_claimed,
    :forensic_policy_defined,
    :hash_after_analysis,
    :hash_at_acquisition,
    :hashes_preserved,
    :hearsay_exception_applies,
    :held_data_destroyed,
    :in_house_decided,
    :investigation_proves_artifacts,
    :legal_hold_applied,
    :need_to_know_bounded,
    :original_preserved,
    :original_timestamps_preserved,
    :ownership_tracked,
    :physical_media_controlled,
    :privileged_culled,
    :production_format_ready,
    :production_timely,
    :recovery_format_readable,
    :reimage_before_collection,
    :relevance_shown,
    :relevant_data_findable,
    :reliability_demonstrated,
    :response_limits_impact,
    :retention_period_defined,
    :rigor_applied,
    :sealed_storage_used,
    :seizure_basis_documented,
    :serial_numbers_recorded,
    :tamper_resistant_storage,
    :trade_secrets_culled,
    :unnecessary_change_avoided,
    :volatility_order_followed,
    :warrant_names_role,
    :warrant_names_system,
    :legacy_justified,
    :mirror_synchronized,
    :dedicated_parity_present,
    :distributed_parity_present,
    :double_parity_present,
    :single_system_presentation,
    :load_balanced,
    :node_failure_tolerated,
    :degraded_operation_planned,
    :scalability_planned,
    :remote_target,
    :batch_schedule_defined,
    :near_real_time,
    :multiple_remote_stores,
    :controller_duplicated,
    :archive_bits_cleared,
    :archive_bits_preserved,
    :restore_chain_complete,
    :offsite_stored,
    :delivery_guaranteed,
    :restore_owner_named,
    :vital_records_covered,
    :physical_copies_duplicated,
    :within_maximum_downtime,
    :backup_frequency_defined,
    :mission_critical_identified,
    :alternate_site_ready,
    :sustained_operation_planned,
    :business_as_usual_defined,
    :critical_processes_only,
    :risk_analysis_feeds_plan,
    :threat_assessed,
    :vulnerability_assessed,
    :impact_assessed,
    :acceptable_level_defined,
    :people_processes_technology_covered,
    :treatment_owner_named,
    :natural_threats_identified,
    :human_threats_identified,
    :technology_threats_identified,
    :infrastructure_threats_identified,
    :threat_sources_identified,
    :likelihood_assessed,
    :vulnerability_by_source_assessed,
    :threats_prioritized,
    :critical_functions_identified,
    :tolerable_impact_defined,
    :outage_effect_over_time_assessed,
    :function_priorities_ranked,
    :recovery_time_frame_defined,
    :resource_requirements_defined,
    :executive_agreement,
    :cash_flow_impact_assessed,
    :service_impact_assessed,
    :data_loss_impact_assessed,
    :mitigation_side_effects_assessed,
    :impact_analysis_refreshed_on_change,
    :backup_interval_within_rpo,
    :contingent_work_recovery_planned,
    :recovery_cost_balanced,
    :space_needs_defined,
    :equipment_needs_defined,
    :contingent_operations_planned,
    :backup_arranged,
    :vendor_agreements_ready,
    :declaration_procedure_defined,
    :notification_procedure_defined,
    :emergency_center_defined,
    :senior_management_approval,
    :executive_team_named,
    :management_team_named,
    :response_teams_named,
    :business_units_represented,
    :partner_same_event_risk_assessed,
    :site_cost_justified,
    :plan_validated,
    :periodic_review_scheduled,
    :change_triggered_review,
    :exercise_findings_fixed,
    :alternate_site_training,
    :emergency_power_training,
    :restorative_backup_training,
    :trained_substitutes_available
  ]

  def evaluate(%{} = request) do
    if valid_record?(request) do
      {:ok, evaluate_record(request)}
    else
      {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  def classify_outcome(true, true), do: :true_positive
  def classify_outcome(false, false), do: :true_negative
  def classify_outcome(true, false), do: :false_positive
  def classify_outcome(false, true), do: :false_negative

  def outcome_metrics(outcomes) when is_list(outcomes) do
    counts = Enum.frequencies(outcomes)
    tp = Map.get(counts, :true_positive, 0)
    tn = Map.get(counts, :true_negative, 0)
    fp = Map.get(counts, :false_positive, 0)
    fn_count = Map.get(counts, :false_negative, 0)

    %{
      true_positives: tp,
      true_negatives: tn,
      false_positives: fp,
      false_negatives: fn_count,
      precision_percent: percent(tp, tp + fp),
      recall_percent: percent(tp, tp + fn_count),
      false_positive_percent: percent(fp, fp + tn),
      false_negative_percent: percent(fn_count, fn_count + tp)
    }
  end

  def raid_profile(:raid0),
    do: %{
      mechanism: :striping,
      unit: :block,
      parity: :none,
      redundant: false,
      tolerated_failures: 0
    }

  def raid_profile(:raid1),
    do: %{
      mechanism: :mirroring,
      unit: :block,
      parity: :mirror,
      redundant: true,
      tolerated_failures: 1
    }

  def raid_profile(:raid2),
    do: %{
      mechanism: :bit_interleaving,
      unit: :bit,
      parity: :error_correction,
      redundant: true,
      tolerated_failures: 1,
      obsolete: true
    }

  def raid_profile(:raid3),
    do: %{
      mechanism: :striping,
      unit: :byte,
      parity: :dedicated,
      redundant: true,
      tolerated_failures: 1
    }

  def raid_profile(:raid4),
    do: %{
      mechanism: :striping,
      unit: :block,
      parity: :dedicated,
      redundant: true,
      tolerated_failures: 1
    }

  def raid_profile(:raid5),
    do: %{
      mechanism: :striping,
      unit: :block,
      parity: :distributed,
      redundant: true,
      tolerated_failures: 1
    }

  def raid_profile(:raid6),
    do: %{
      mechanism: :striping,
      unit: :block,
      parity: :double_distributed,
      redundant: true,
      tolerated_failures: 2
    }

  def raid_profile(:raid10),
    do: %{
      mechanism: :mirrored_striping,
      unit: :block,
      parity: :mirror,
      redundant: true,
      tolerated_failures: 1
    }

  def raid_profile(_level), do: nil

  def backup_restore_media(:full, _days_since_full), do: 1
  def backup_restore_media(:differential, _days_since_full), do: 2

  def backup_restore_media(:incremental, days_since_full)
      when is_integer(days_since_full) and days_since_full >= 0,
      do: 1 + days_since_full

  def backup_restore_media(:mirroring, _days_since_full), do: 0
  def backup_restore_media(_type, _days_since_full), do: nil

  def maximum_tolerable_downtime(rto_minutes, wrt_minutes)
      when is_integer(rto_minutes) and rto_minutes >= 0 and is_integer(wrt_minutes) and
             wrt_minutes >= 0,
      do: rto_minutes + wrt_minutes

  def maximum_tolerable_downtime(_rto_minutes, _wrt_minutes), do: nil

  def recovery_window(mtd_minutes, rto_minutes, wrt_minutes)
      when is_integer(mtd_minutes) and mtd_minutes >= 0 and is_integer(rto_minutes) and
             rto_minutes >= 0 and is_integer(wrt_minutes) and wrt_minutes >= 0 do
    required = rto_minutes + wrt_minutes

    %{
      maximum_tolerable_downtime_minutes: mtd_minutes,
      recovery_time_objective_minutes: rto_minutes,
      work_recovery_time_minutes: wrt_minutes,
      required_minutes: required,
      slack_minutes: mtd_minutes - required,
      fits: required <= mtd_minutes,
      tier: recovery_tier(mtd_minutes)
    }
  end

  def recovery_window(_mtd_minutes, _rto_minutes, _wrt_minutes), do: nil

  def recovery_tier(0), do: :immediate

  def recovery_tier(minutes) when is_integer(minutes) and minutes > 0 and minutes <= 240,
    do: :quick

  def recovery_tier(minutes) when is_integer(minutes) and minutes > 240 and minutes <= 480,
    do: :same_day

  def recovery_tier(minutes) when is_integer(minutes) and minutes > 480 and minutes <= 1440,
    do: :one_day

  def recovery_tier(minutes) when is_integer(minutes) and minutes > 1440 and minutes <= 4320,
    do: :three_day

  def recovery_tier(minutes) when is_integer(minutes) and minutes > 4320, do: :extended
  def recovery_tier(_minutes), do: nil

  def site_strategy_profile(:no_recovery),
    do: %{equipped: false, staffed: false, response: :none, requires_decision: true}

  def site_strategy_profile(:self_service),
    do: %{equipped: :own_facilities, staffed: :own_staff, response: :internal}

  def site_strategy_profile(:reciprocal),
    do: %{equipped: :partner, staffed: :shared, response: :agreed, shared_event_risk: true}

  def site_strategy_profile(:hot),
    do: %{equipped: true, staffed: true, response: :immediate, cost: :highest}

  def site_strategy_profile(:warm),
    do: %{equipped: :partial, staffed: false, response: :hours, cost: :middle}

  def site_strategy_profile(:cold),
    do: %{equipped: false, staffed: false, response: :days, cost: :lowest}

  def site_strategy_profile(:hybrid),
    do: %{equipped: :mixed, staffed: :mixed, response: :staged}

  def site_strategy_profile(:multiple_processing),
    do: %{equipped: true, staffed: true, response: :immediate, dispersed: true}

  def site_strategy_profile(:mobile),
    do: %{equipped: :delivered, staffed: false, response: :half_day_to_three_days}

  def site_strategy_profile(_strategy), do: nil

  def exercise_profile(:checklist),
    do: %{depth: 1, executes_recovery: false, proves_failover: false}

  def exercise_profile(:walkthrough),
    do: %{depth: 2, executes_recovery: false, proves_failover: false}

  def exercise_profile(:tabletop),
    do: %{depth: 3, executes_recovery: false, proves_failover: false, scenario_driven: true}

  def exercise_profile(:parallel),
    do: %{depth: 4, executes_recovery: true, proves_failover: false, primary_stays_live: true}

  def exercise_profile(:full_interruption),
    do: %{depth: 5, executes_recovery: true, proves_failover: true}

  def exercise_profile(_type), do: nil

  defp percent(_numerator, 0), do: nil
  defp percent(numerator, denominator), do: div(numerator * 100, denominator)

  defp valid_record?(%{kind: kind} = record) when kind in @kinds do
    Enum.all?(@boolean_fields, fn field ->
      value = Map.get(record, field, false)
      is_boolean(value)
    end) and
      Map.get(record, :placement, :internal) in @placements and
      Map.get(record, :incident_type, :operational) in @incident_types and
      Map.get(record, :origin, :unknown) in @origins and
      Map.get(record, :isolation_decision, :undecided) in @isolation_decisions and
      Map.get(record, :severity, :medium) in @severities and
      Map.get(record, :investigation_goal, :root_cause) in @investigation_goals and
      Map.get(record, :evidence_type, :documentary) in @evidence_types and
      Map.get(record, :seizure_basis, :none) in @seizure_bases and
      Map.get(record, :raid_level, :none) in @raid_levels and
      Map.get(record, :cluster_mode, :none) in @cluster_modes and
      Map.get(record, :redundancy_mode, :none) in @redundancy_modes and
      Map.get(record, :backup_type, :none) in @backup_types and
      Map.get(record, :plan_type, :none) in @plan_types and
      Map.get(record, :risk_treatment, :none) in @risk_treatments and
      Map.get(record, :site_strategy, :none) in @site_strategies and
      Map.get(record, :exercise_type, :none) in @exercise_types and
      categories?(Map.get(record, :threat_categories, [])) and
      level?(Map.get(record, :review_age_days, 0), 3650) and
      level?(Map.get(record, :replicas, 1), 100) and
      level?(Map.get(record, :clock_skew_seconds, 0), 86_400) and
      level?(Map.get(record, :node_count, 0), 10_000) and
      level?(Map.get(record, :days_since_full, 0), 3650) and
      level?(Map.get(record, :sustained_days, 0), 3650) and
      level?(Map.get(record, :mtd_minutes, 0), 525_600) and
      level?(Map.get(record, :rto_minutes, 0), 525_600) and
      level?(Map.get(record, :wrt_minutes, 0), 525_600) and
      level?(Map.get(record, :rpo_minutes, 0), 525_600) and
      level?(Map.get(record, :backup_interval_minutes, 0), 525_600) and
      level?(Map.get(record, :site_response_minutes, 0), 525_600)
  end

  defp valid_record?(_record), do: false
  defp level?(value, max), do: is_integer(value) and value >= 0 and value <= max

  defp categories?(categories) when is_list(categories),
    do: Enum.all?(categories, &(&1 in @threat_categories))

  defp categories?(_categories), do: false
  defp flag(record, field), do: Map.get(record, field, false)

  defp evaluate_record(record) do
    reasons =
      []
      |> outcome_reasons(record)
      |> signature_reasons(record)
      |> protocol_reasons(record)
      |> anomaly_reasons(record)
      |> honeypot_reasons(record)
      |> siem_reasons(record)
      |> monitoring_reasons(record)
      |> user_reasons(record)
      |> audit_reasons(record)
      |> preparation_reasons(record)
      |> incident_type_reasons(record)
      |> log_scope_reasons(record)
      |> detection_reasons(record)
      |> containment_reasons(record)
      |> reporting_reasons(record)
      |> recovery_reasons(record)
      |> lessons_reasons(record)
      |> forensic_policy_reasons(record)
      |> forensic_collection_reasons(record)
      |> evidence_admissibility_reasons(record)
      |> search_seizure_reasons(record)
      |> discovery_reasons(record)
      |> retention_ownership_reasons(record)
      |> evidence_handling_reasons(record)
      |> raid_reasons(record)
      |> clustering_reasons(record)
      |> redundancy_reasons(record)
      |> backup_reasons(record)
      |> continuity_reasons(record)
      |> continuity_risk_reasons(record)
      |> threat_vulnerability_reasons(record)
      |> business_impact_reasons(record)
      |> recovery_objective_reasons(record)
      |> recovery_strategy_reasons(record)
      |> continuity_exercise_reasons(record)

    %{
      kind: record.kind,
      outcome:
        if(record.kind == :detection_outcome,
          do: classify_outcome(flag(record, :alerted), flag(record, :malicious)),
          else: nil
        ),
      decision: decide(reasons),
      reasons: reasons,
      score: max(0, 100 - 10 * length(reasons))
    }
  end

  defp outcome_reasons(reasons, %{kind: :detection_outcome} = record) do
    outcome = classify_outcome(flag(record, :alerted), flag(record, :malicious))

    reasons
    |> add_if(outcome == :false_negative, :attack_missed)
    |> add_if(outcome == :false_positive, :normal_traffic_alerted)
  end

  defp outcome_reasons(reasons, _record), do: reasons

  defp signature_reasons(reasons, %{kind: :signature} = record) do
    reasons
    |> add_unless(flag(record, :pattern_known), :pattern_unknown)
    |> add_if(
      flag(record, :encrypted) or not flag(record, :content_inspectable),
      :content_uninspectable
    )
    |> add_if(flag(record, :polymorphic), :payload_polymorphic)
    |> add_unless(flag(record, :direction_matches), :direction_mismatch)
    |> add_unless(flag(record, :state_matches), :state_mismatch)
    |> add_unless(flag(record, :service_matches), :service_mismatch)
    |> add_unless(flag(record, :case_normalized), :case_not_normalized)
  end

  defp signature_reasons(reasons, _record), do: reasons

  defp protocol_reasons(reasons, %{kind: :protocol_behavior} = record) do
    reasons
    |> add_unless(flag(record, :model_defined), :protocol_model_absent)
    |> add_if(flag(record, :deviation_observed), :protocol_deviation)
    |> add_if(
      flag(record, :deviation_observed) and flag(record, :known_nonstandard),
      :nonstandard_implementation_possible
    )
  end

  defp protocol_reasons(reasons, _record), do: reasons

  defp anomaly_reasons(reasons, %{kind: :anomaly} = record) do
    reasons
    |> add_unless(flag(record, :baseline_defined), :baseline_absent)
    |> add_unless(flag(record, :scope_understood), :scope_not_understood)
    |> add_if(
      flag(record, :deviation_observed) and not flag(record, :change_explained),
      :anomaly_unexplained
    )
  end

  defp anomaly_reasons(reasons, _record), do: reasons

  defp honeypot_reasons(reasons, %{kind: :honeypot} = record) do
    reasons
    |> add_if(flag(record, :business_purpose), :decoy_has_business_purpose)
    |> add_if(flag(record, :interaction_observed), :decoy_interaction_suspect)
    |> add_if(
      Map.get(record, :placement, :internal) == :public and
        not flag(record, :intelligence_actioned),
      :public_decoy_intelligence_unactioned
    )
    |> add_unless(flag(record, :sources_centralized), :decoy_events_not_centralized)
  end

  defp honeypot_reasons(reasons, _record), do: reasons

  defp siem_reasons(reasons, %{kind: :siem} = record) do
    reasons
    |> add_unless(flag(record, :events_consolidated), :events_not_consolidated)
    |> add_unless(flag(record, :review_owner_named), :review_owner_absent)
    |> add_unless(flag(record, :response_path_defined), :response_path_absent)
    |> add_unless(flag(record, :review_current), :review_not_current)
  end

  defp siem_reasons(reasons, _record), do: reasons

  defp monitoring_reasons(reasons, %{kind: :continuous_monitoring} = record) do
    reasons
    |> add_unless(flag(record, :sources_centralized), :sources_not_centralized)
    |> add_unless(flag(record, :metrics_defined), :metrics_undefined)
    |> add_unless(flag(record, :metrics_watched), :metrics_unwatched)
    |> add_unless(flag(record, :review_current), :monitoring_review_stale)
  end

  defp monitoring_reasons(reasons, _record), do: reasons

  defp user_reasons(reasons, %{kind: :user_monitoring} = record) do
    reasons
    |> add_unless(flag(record, :uniform), :monitoring_not_uniform)
    |> add_unless(flag(record, :lawful), :monitoring_not_lawful)
    |> add_unless(flag(record, :notice_given), :notice_absent)
    |> add_unless(flag(record, :consent_stated), :consent_not_stated)
    |> add_unless(flag(record, :consequences_stated), :consequences_not_stated)
    |> add_unless(flag(record, :privacy_disclaimed), :privacy_not_disclaimed)
  end

  defp user_reasons(reasons, _record), do: reasons

  defp audit_reasons(reasons, %{kind: :audit_trail} = record) do
    reasons
    |> add_unless(flag(record, :actor_recorded), :actor_not_recorded)
    |> add_unless(flag(record, :date_recorded), :date_not_recorded)
    |> add_unless(flag(record, :time_recorded), :time_not_recorded)
    |> add_unless(flag(record, :location_recorded), :location_not_recorded)
    |> add_unless(flag(record, :centralized), :logs_not_centralized)
    |> add_unless(flag(record, :integrity_protected), :integrity_unprotected)
    |> add_unless(flag(record, :offsite_retained), :offsite_retention_absent)
    |> add_unless(flag(record, :available_during_breach), :unavailable_during_breach)
    |> add_unless(flag(record, :backup_current), :backup_stale)
    |> add_unless(flag(record, :time_synchronized), :time_not_synchronized)
    |> add_if(Map.get(record, :clock_skew_seconds, 0) > 5, :clock_skew_excessive)
    |> add_unless(flag(record, :review_scheduled), :review_not_scheduled)
    |> add_if(Map.get(record, :review_age_days, 0) > 7, :review_overdue)
    |> add_if(Map.get(record, :replicas, 1) < 2, :single_log_copy)
  end

  defp audit_reasons(reasons, _record), do: reasons

  defp preparation_reasons(reasons, %{kind: :incident_preparation} = record) do
    reasons
    |> add_unless(flag(record, :legal_action_decided), :legal_action_undecided)
    |> add_unless(flag(record, :authority_decided), :authority_undecided)
    |> add_unless(flag(record, :root_cause_decided), :root_cause_undecided)
    |> add_unless(flag(record, :persistence_decided), :persistence_undecided)
    |> add_unless(flag(record, :templates_ready), :templates_absent)
    |> add_unless(flag(record, :policy_defined), :policy_absent)
    |> add_unless(flag(record, :interorganization_path_defined), :interorganization_path_absent)
    |> add_unless(flag(record, :management_support), :management_support_absent)
    |> add_unless(flag(record, :team_selected), :team_not_selected)
    |> add_unless(flag(record, :external_contacts_defined), :external_contacts_absent)
    |> add_unless(flag(record, :notification_decided), :notification_undecided)
    |> add_unless(flag(record, :containment_strategy_decided), :containment_strategy_undecided)
    |> add_unless(
      flag(record, :disaster_recovery_includes_incident_handling),
      :disaster_recovery_excludes_incidents
    )
    |> add_unless(flag(record, :checklist_current), :checklist_stale)
    |> add_unless(flag(record, :emergency_communications_ready), :emergency_communications_absent)
    |> add_unless(flag(record, :credentials_escrowed), :credentials_not_escrowed)
    |> add_unless(flag(record, :escrow_current), :escrow_stale)
    |> add_unless(flag(record, :jump_bag_ready), :jump_bag_absent)
    |> add_unless(flag(record, :training_current), :training_stale)
    |> add_unless(flag(record, :rest_rotation_planned), :rest_rotation_unplanned)
    |> add_if(
      flag(record, :privileged_use_planned) and not flag(record, :privileged_use_qualified),
      :unqualified_privileged_use
    )
  end

  defp preparation_reasons(reasons, _record), do: reasons

  defp log_scope_reasons(reasons, %{kind: :incident_log_scope} = record) do
    origin = Map.get(record, :origin, :unknown)

    reasons
    |> add_unless(flag(record, :perimeter_logs_collected), :perimeter_logs_absent)
    |> add_if(
      flag(record, :translation_present) and not flag(record, :address_translation_correlated),
      :address_translation_uncorrelated
    )
    |> add_unless(flag(record, :connected_systems_enumerated), :connected_systems_not_enumerated)
    |> add_unless(
      flag(record, :exfiltration_destinations_included),
      :exfiltration_destinations_excluded
    )
    |> add_unless(flag(record, :provider_log_package_ready), :provider_log_package_absent)
    |> add_unless(flag(record, :historical_lookback_done), :historical_lookback_absent)
    |> add_if(
      (flag(record, :pivot_suspected) or origin in [:internal, :pivoted]) and
        not flag(record, :internal_logs_checked),
      :internal_logs_unchecked
    )
    |> add_unless(
      flag(record, :internal_log_retention_defined),
      :internal_log_retention_undefined
    )
    |> add_unless(flag(record, :internal_logs_tuned), :internal_logs_untuned)
  end

  defp log_scope_reasons(reasons, _record), do: reasons

  defp detection_reasons(reasons, %{kind: :incident_detection} = record) do
    reasons
    |> add_unless(flag(record, :alerted_early), :alert_not_early)
    |> add_unless(flag(record, :facts_reviewed), :facts_unreviewed)
    |> add_if(flag(record, :premature_verdict), :premature_verdict)
    |> add_unless(flag(record, :correct_people_notified), :correct_people_not_notified)
    |> add_unless(flag(record, :ticket_tracked), :ticket_untracked)
    |> add_unless(flag(record, :primary_handler_assigned), :primary_handler_absent)
    |> add_unless(flag(record, :event_classified), :event_unclassified)
    |> add_unless(flag(record, :smart_assignment), :assignment_not_smart)
    |> add_unless(flag(record, :witnesses_identified), :witnesses_unidentified)
    |> add_unless(flag(record, :statements_captured), :statements_not_captured)
    |> add_unless(flag(record, :evidence_identified), :evidence_unidentified)
    |> add_unless(flag(record, :reliable_method_applied), :method_unreliable)
    |> add_unless(
      flag(record, :law_enforcement_decided_by_management),
      :law_enforcement_undecided
    )
    |> add_unless(flag(record, :response_mode_decided), :response_mode_undecided)
    |> add_unless(flag(record, :stand_down_qualified), :stand_down_unqualified)
    |> add_if(
      flag(record, :changes_planned) and not flag(record, :clean_backup_before_change),
      :modification_before_clean_backup
    )
  end

  defp detection_reasons(reasons, _record), do: reasons

  defp containment_reasons(reasons, %{kind: :incident_containment} = record) do
    reasons
    |> add_unless(flag(record, :scope_defined), :containment_scope_absent)
    |> add_unless(flag(record, :area_secured), :area_unsecured)
    |> add_unless(flag(record, :forensic_backup_sealed), :forensic_backup_unsealed)
    |> add_unless(flag(record, :evidence_copy_separate), :evidence_copy_not_separate)
    |> add_unless(flag(record, :volatile_capture_decided), :volatile_capture_undecided)
    |> add_if(
      Map.get(record, :isolation_decision, :undecided) == :undecided,
      :isolation_undecided
    )
    |> add_unless(flag(record, :credential_rotation_done), :credentials_not_rotated)
    |> add_unless(flag(record, :legal_privacy_reviewed), :legal_privacy_unreviewed)
    |> add_unless(flag(record, :cause_identified), :cause_unidentified)
    |> add_unless(flag(record, :vector_closed), :vector_open)
    |> add_unless(flag(record, :neighbor_scan_completed), :neighbors_unscanned)
    |> add_unless(flag(record, :vulnerability_scan_completed), :vulnerabilities_unscanned)
    |> add_unless(flag(record, :defenses_improved), :defenses_not_improved)
    |> add_if(
      flag(record, :return_to_production_planned) and
        not (flag(record, :cause_identified) and flag(record, :vector_closed)),
      :return_before_vector_closed
    )
  end

  defp containment_reasons(reasons, _record), do: reasons

  defp reporting_reasons(reasons, %{kind: :incident_reporting} = record) do
    reasons
    |> add_unless(flag(record, :technical_report_current), :technical_report_stale)
    |> add_unless(flag(record, :management_report_current), :management_report_stale)
    |> add_unless(flag(record, :reporting_capacity_reserved), :reporting_capacity_unreserved)
    |> add_if(
      flag(record, :recovery_imminent) and not flag(record, :formal_report_ready),
      :formal_report_absent
    )
  end

  defp reporting_reasons(reasons, _record), do: reasons

  defp recovery_reasons(reasons, %{kind: :incident_recovery} = record) do
    reasons
    |> add_unless(flag(record, :eradication_complete), :eradication_incomplete)
    |> add_unless(flag(record, :restore_source_known_good), :restore_source_untrusted)
    |> add_unless(flag(record, :integrity_diff_clean), :integrity_diff_dirty)
    |> add_unless(flag(record, :functionality_validated), :functionality_unvalidated)
    |> add_unless(flag(record, :owner_approved_return), :owner_approval_absent)
    |> add_if(
      flag(record, :return_decided) and not flag(record, :owner_approved_return),
      :return_without_owner_approval
    )
    |> add_unless(flag(record, :recurrence_monitoring), :recurrence_unmonitored)
    |> add_unless(flag(record, :short_term_remediation_done), :short_term_remediation_absent)
    |> add_unless(flag(record, :long_term_remediation_planned), :long_term_remediation_unplanned)
    |> add_unless(flag(record, :root_cause_addressed), :root_cause_unaddressed)
    |> add_if(
      flag(record, :credential_theft_involved) and not flag(record, :second_factor_enforced),
      :second_factor_absent
    )
    |> add_unless(flag(record, :patching_process_improved), :patching_process_not_improved)
  end

  defp recovery_reasons(reasons, _record), do: reasons

  defp lessons_reasons(reasons, %{kind: :incident_lessons} = record) do
    reasons
    |> add_unless(flag(record, :report_reviewed), :report_unreviewed)
    |> add_if(
      not (flag(record, :consensus_reached) or flag(record, :dissent_recorded)),
      :consensus_and_dissent_absent
    )
    |> add_unless(flag(record, :blame_free_review), :review_not_blame_free)
    |> add_unless(
      flag(record, :recommendations_sent_to_management),
      :recommendations_not_sent
    )
    |> add_unless(flag(record, :follow_up_scheduled), :follow_up_unscheduled)
    |> add_unless(flag(record, :preparation_updates_defined), :preparation_updates_absent)
    |> add_unless(flag(record, :detect_faster_defined), :detect_faster_undefined)
    |> add_unless(flag(record, :prevent_defined), :prevent_undefined)
    |> add_unless(flag(record, :respond_faster_defined), :respond_faster_undefined)
  end

  defp lessons_reasons(reasons, _record), do: reasons

  defp incident_type_reasons(reasons, %{kind: :incident_type} = record) do
    type = Map.get(record, :incident_type, :operational)

    reasons
    |> add_if(
      type in [:criminal, :termination] and not flag(record, :evidence_preserved),
      :evidence_not_preserved
    )
    |> add_if(type == :criminal and not flag(record, :custody_intact), :custody_broken)
    |> add_if(type == :privacy and not flag(record, :review_owner_named), :privacy_owner_absent)
    |> add_if(
      type == :privacy and not flag(record, :response_path_defined),
      :privacy_response_absent
    )
  end

  defp incident_type_reasons(reasons, _record), do: reasons

  defp forensic_policy_reasons(reasons, %{kind: :forensic_policy} = record) do
    goal = Map.get(record, :investigation_goal, :root_cause)

    reasons
    |> add_unless(flag(record, :forensic_policy_defined), :forensic_policy_absent)
    |> add_unless(flag(record, :analysis_after_compromise_decided), :analysis_decision_absent)
    |> add_unless(flag(record, :in_house_decided), :in_house_undecided)
    |> add_unless(flag(record, :expectations_set), :expectations_unset)
    |> add_unless(flag(record, :response_limits_impact), :impact_not_limited)
    |> add_unless(flag(record, :need_to_know_bounded), :need_to_know_unbounded)
    |> add_unless(flag(record, :rigor_applied), :investigation_not_rigorous)
    |> add_unless(flag(record, :disclosure_duty_reviewed), :disclosure_duty_unreviewed)
    |> add_unless(flag(record, :breach_factors_weighed), :breach_factors_unweighed)
    |> add_if(flag(record, :reimage_before_collection), :reimage_before_collection)
    |> add_if(
      goal in [:prosecution, :civil, :regulatory] and
        not flag(record, :investigation_proves_artifacts),
      :artifacts_unproven
    )
  end

  defp forensic_policy_reasons(reasons, _record), do: reasons

  defp forensic_collection_reasons(reasons, %{kind: :forensic_collection} = record) do
    reasons
    |> add_unless(
      flag(record, :collection_forensically_sound),
      :collection_not_forensically_sound
    )
    |> add_unless(flag(record, :unnecessary_change_avoided), :unnecessary_change_made)
    |> add_unless(flag(record, :volatility_order_followed), :volatility_order_ignored)
    |> add_unless(flag(record, :binary_image_taken), :binary_image_absent)
    |> add_unless(flag(record, :hash_at_acquisition), :acquisition_hash_absent)
    |> add_unless(flag(record, :hash_after_analysis), :post_analysis_hash_absent)
    |> add_unless(flag(record, :analysis_on_copy), :analysis_on_original)
    |> add_unless(flag(record, :original_preserved), :original_not_preserved)
  end

  defp forensic_collection_reasons(reasons, _record), do: reasons

  defp evidence_admissibility_reasons(reasons, %{kind: :evidence_admissibility} = record) do
    type = Map.get(record, :evidence_type, :documentary)

    reasons
    |> add_unless(flag(record, :best_evidence_used), :best_evidence_not_used)
    |> add_unless(flag(record, :custody_time_recorded), :custody_time_absent)
    |> add_unless(flag(record, :custody_location_recorded), :custody_location_absent)
    |> add_unless(flag(record, :custody_manner_recorded), :custody_manner_absent)
    |> add_unless(flag(record, :custody_controller_named), :custody_controller_absent)
    |> add_unless(flag(record, :tamper_resistant_storage), :storage_not_tamper_resistant)
    |> add_unless(flag(record, :custody_attested), :custody_unattested)
    |> add_unless(flag(record, :custody_reviewable), :custody_not_reviewable)
    |> add_unless(flag(record, :relevance_shown), :relevance_unshown)
    |> add_unless(flag(record, :reliability_demonstrated), :reliability_undemonstrated)
    |> add_unless(flag(record, :hash_at_acquisition), :integrity_hash_absent)
    |> add_if(
      type == :hearsay and not flag(record, :hearsay_exception_applies),
      :hearsay_without_exception
    )
  end

  defp evidence_admissibility_reasons(reasons, _record), do: reasons

  defp search_seizure_reasons(reasons, %{kind: :search_seizure} = record) do
    basis = Map.get(record, :seizure_basis, :none)

    reasons
    |> add_unless(flag(record, :seizure_basis_documented), :seizure_basis_undocumented)
    |> add_unless(flag(record, :serial_numbers_recorded), :serial_numbers_unrecorded)
    |> add_unless(flag(record, :sealed_storage_used), :seized_storage_unsealed)
    |> add_if(basis == :none, :seizure_without_basis)
    |> add_if(
      basis == :warrant and not flag(record, :warrant_names_system),
      :warrant_system_unnamed
    )
    |> add_if(basis == :warrant and not flag(record, :warrant_names_role), :warrant_role_unnamed)
  end

  defp search_seizure_reasons(reasons, _record), do: reasons

  defp discovery_reasons(reasons, %{kind: :discovery} = record) do
    reasons
    |> add_unless(flag(record, :legal_hold_applied), :legal_hold_absent)
    |> add_unless(flag(record, :production_timely), :production_untimely)
    |> add_unless(flag(record, :production_format_ready), :production_format_unready)
    |> add_unless(flag(record, :electronic_inventory_ready), :electronic_inventory_absent)
    |> add_unless(flag(record, :relevant_data_findable), :relevant_data_unfindable)
    |> add_unless(flag(record, :asset_control_tracked), :asset_control_untracked)
    |> add_unless(flag(record, :physical_media_controlled), :physical_media_uncontrolled)
    |> add_unless(flag(record, :recovery_format_readable), :recovery_format_unreadable)
    |> add_if(flag(record, :held_data_destroyed), :legal_hold_data_destroyed)
  end

  defp discovery_reasons(reasons, _record), do: reasons

  defp retention_ownership_reasons(reasons, %{kind: :retention_ownership} = record) do
    reasons
    |> add_unless(flag(record, :retention_period_defined), :retention_period_undefined)
    |> add_unless(flag(record, :destruction_policy_defined), :destruction_policy_undefined)
    |> add_unless(flag(record, :custodians_tracked), :custodians_untracked)
    |> add_unless(flag(record, :ownership_tracked), :ownership_untracked)
    |> add_if(
      flag(record, :legal_hold_applied) and flag(record, :destruction_on_schedule),
      :held_data_scheduled_for_destruction
    )
  end

  defp retention_ownership_reasons(reasons, _record), do: reasons

  defp evidence_handling_reasons(reasons, %{kind: :evidence_handling} = record) do
    reasons
    |> add_unless(flag(record, :privileged_culled), :privileged_not_culled)
    |> add_unless(flag(record, :trade_secrets_culled), :trade_secrets_not_culled)
    |> add_unless(flag(record, :hashes_preserved), :hashes_not_preserved)
    |> add_unless(
      flag(record, :original_timestamps_preserved),
      :original_timestamps_not_preserved
    )
    |> add_unless(flag(record, :custody_reviewable), :handling_custody_not_reviewable)
    |> add_unless(flag(record, :original_preserved), :handled_original_not_preserved)
  end

  defp evidence_handling_reasons(reasons, _record), do: reasons

  defp raid_reasons(reasons, %{kind: :raid_fault_tolerance} = record) do
    level = Map.get(record, :raid_level, :none)

    reasons
    |> add_unless(flag(record, :backup_separate_from_array), :array_treated_as_backup)
    |> add_unless(flag(record, :array_monitored), :array_unmonitored)
    |> add_if(
      flag(record, :fault_tolerance_claimed) and level in [:raid0, :none],
      :fault_tolerance_without_redundancy
    )
    |> add_if(
      level == :raid2 and not flag(record, :legacy_justified),
      :obsolete_array_unjustified
    )
    |> add_if(
      level in [:raid1, :raid10] and not flag(record, :mirror_synchronized),
      :mirror_unsynchronized
    )
    |> add_if(
      level in [:raid3, :raid4] and not flag(record, :dedicated_parity_present),
      :dedicated_parity_absent
    )
    |> add_if(
      level in [:raid5, :raid6] and not flag(record, :distributed_parity_present),
      :distributed_parity_absent
    )
    |> add_if(level == :raid6 and not flag(record, :double_parity_present), :double_parity_absent)
  end

  defp raid_reasons(reasons, _record), do: reasons

  defp clustering_reasons(reasons, %{kind: :server_clustering} = record) do
    reasons
    |> add_unless(flag(record, :single_system_presentation), :cluster_not_single_system)
    |> add_unless(flag(record, :load_balanced), :cluster_load_unbalanced)
    |> add_unless(flag(record, :node_failure_tolerated), :node_failure_not_tolerated)
    |> add_unless(flag(record, :degraded_operation_planned), :degraded_operation_unplanned)
    |> add_unless(flag(record, :scalability_planned), :cluster_scalability_unplanned)
    |> add_if(Map.get(record, :node_count, 0) < 2, :cluster_too_small)
    |> add_if(
      Map.get(record, :cluster_mode, :none) != :load_sharing,
      :standby_presented_as_cluster
    )
  end

  defp clustering_reasons(reasons, _record), do: reasons

  defp redundancy_reasons(reasons, %{kind: :data_redundancy} = record) do
    mode = Map.get(record, :redundancy_mode, :none)

    reasons
    |> add_if(mode == :none, :redundancy_mode_undefined)
    |> add_if(
      mode in [:electronic_vaulting, :remote_journaling, :database_shadowing] and
        not flag(record, :remote_target),
      :redundancy_not_remote
    )
    |> add_if(
      mode == :electronic_vaulting and not flag(record, :batch_schedule_defined),
      :vaulting_schedule_undefined
    )
    |> add_if(
      mode == :remote_journaling and not flag(record, :near_real_time),
      :journaling_not_near_real_time
    )
    |> add_if(
      mode == :database_shadowing and not flag(record, :multiple_remote_stores),
      :shadowing_single_store
    )
    |> add_if(
      mode == :disk_duplexing and not flag(record, :controller_duplicated),
      :controller_not_duplicated
    )
  end

  defp redundancy_reasons(reasons, _record), do: reasons

  defp backup_reasons(reasons, %{kind: :backup_strategy} = record) do
    type = Map.get(record, :backup_type, :none)

    reasons
    |> add_if(type == :none, :no_backup_no_recovery)
    |> add_unless(flag(record, :backup_frequency_defined), :backup_frequency_undefined)
    |> add_unless(flag(record, :offsite_stored), :backup_not_offsite)
    |> add_unless(flag(record, :delivery_guaranteed), :backup_delivery_unguaranteed)
    |> add_unless(flag(record, :restore_owner_named), :restore_owner_unnamed)
    |> add_unless(flag(record, :vital_records_covered), :vital_records_uncovered)
    |> add_unless(flag(record, :physical_copies_duplicated), :physical_copies_not_duplicated)
    |> add_unless(flag(record, :within_maximum_downtime), :recovery_exceeds_maximum_downtime)
    |> add_if(
      type in [:full, :incremental] and not flag(record, :archive_bits_cleared),
      :archive_bits_not_cleared
    )
    |> add_if(
      type == :differential and not flag(record, :archive_bits_preserved),
      :archive_bits_cleared_by_differential
    )
    |> add_if(
      type == :incremental and not flag(record, :restore_chain_complete),
      :restore_chain_incomplete
    )
  end

  defp backup_reasons(reasons, _record), do: reasons

  defp continuity_reasons(reasons, %{kind: :continuity_plan} = record) do
    plan = Map.get(record, :plan_type, :none)

    reasons
    |> add_if(plan == :none, :continuity_plan_undefined)
    |> add_unless(flag(record, :mission_critical_identified), :mission_critical_unidentified)
    |> add_unless(flag(record, :risk_analysis_feeds_plan), :plan_without_risk_analysis)
    |> add_unless(flag(record, :business_as_usual_defined), :business_as_usual_undefined)
    |> add_if(
      plan in [:continuity_of_operations, :disaster_recovery] and
        not flag(record, :alternate_site_ready),
      :alternate_site_unready
    )
    |> add_if(
      plan == :continuity_of_operations and
        (not flag(record, :sustained_operation_planned) or
           Map.get(record, :sustained_days, 0) < 30),
      :sustained_operation_short
    )
    |> add_if(
      plan == :disaster_recovery and not flag(record, :critical_processes_only),
      :disaster_scope_unbounded
    )
  end

  defp continuity_reasons(reasons, _record), do: reasons

  defp continuity_risk_reasons(reasons, %{kind: :continuity_risk} = record) do
    reasons
    |> add_unless(flag(record, :threat_assessed), :threat_unassessed)
    |> add_unless(flag(record, :vulnerability_assessed), :vulnerability_unassessed)
    |> add_unless(flag(record, :impact_assessed), :impact_unassessed)
    |> add_unless(
      flag(record, :people_processes_technology_covered),
      :risk_scope_incomplete
    )
    |> add_unless(flag(record, :acceptable_level_defined), :acceptable_risk_undefined)
    |> add_unless(flag(record, :treatment_owner_named), :treatment_owner_unnamed)
    |> add_if(Map.get(record, :risk_treatment, :none) == :none, :risk_treatment_undecided)
  end

  defp continuity_risk_reasons(reasons, _record), do: reasons

  defp threat_vulnerability_reasons(
         reasons,
         %{kind: :threat_vulnerability_assessment} = record
       ) do
    categories = Map.get(record, :threat_categories, [])

    reasons
    |> add_unless(flag(record, :natural_threats_identified), :natural_threats_unidentified)
    |> add_unless(flag(record, :human_threats_identified), :human_threats_unidentified)
    |> add_unless(
      flag(record, :technology_threats_identified),
      :technology_threats_unidentified
    )
    |> add_unless(
      flag(record, :infrastructure_threats_identified),
      :infrastructure_threats_unidentified
    )
    |> add_if(
      categories != [] and length(Enum.uniq(categories)) < length(@threat_categories),
      :threat_categories_incomplete
    )
    |> add_unless(flag(record, :threat_sources_identified), :threat_sources_unidentified)
    |> add_unless(flag(record, :likelihood_assessed), :threat_likelihood_unassessed)
    |> add_unless(
      flag(record, :vulnerability_by_source_assessed),
      :vulnerability_by_source_unassessed
    )
    |> add_unless(flag(record, :threats_prioritized), :threats_unprioritized)
  end

  defp threat_vulnerability_reasons(reasons, _record), do: reasons

  defp business_impact_reasons(reasons, %{kind: :business_impact_analysis} = record) do
    reasons
    |> add_unless(flag(record, :critical_functions_identified), :critical_functions_unidentified)
    |> add_unless(flag(record, :tolerable_impact_defined), :tolerable_impact_undefined)
    |> add_unless(
      flag(record, :outage_effect_over_time_assessed),
      :outage_effect_over_time_unassessed
    )
    |> add_unless(flag(record, :function_priorities_ranked), :function_priorities_unranked)
    |> add_unless(flag(record, :recovery_time_frame_defined), :recovery_time_frame_undefined)
    |> add_unless(flag(record, :resource_requirements_defined), :resource_requirements_undefined)
    |> add_unless(flag(record, :executive_agreement), :impact_without_executive_agreement)
    |> add_unless(flag(record, :cash_flow_impact_assessed), :cash_flow_impact_unassessed)
    |> add_unless(flag(record, :service_impact_assessed), :service_impact_unassessed)
    |> add_unless(flag(record, :data_loss_impact_assessed), :data_loss_impact_unassessed)
    |> add_unless(
      flag(record, :mitigation_side_effects_assessed),
      :mitigation_side_effects_unassessed
    )
    |> add_unless(
      flag(record, :impact_analysis_refreshed_on_change),
      :impact_analysis_stale_on_change
    )
    |> add_unless(flag(record, :risk_analysis_feeds_plan), :impact_without_risk_analysis)
  end

  defp business_impact_reasons(reasons, _record), do: reasons

  defp recovery_objective_reasons(reasons, %{kind: :recovery_objectives} = record) do
    mtd = Map.get(record, :mtd_minutes, 0)
    rto = Map.get(record, :rto_minutes, 0)
    wrt = Map.get(record, :wrt_minutes, 0)
    rpo = Map.get(record, :rpo_minutes, 0)
    interval = Map.get(record, :backup_interval_minutes, 0)

    reasons
    |> add_if(mtd == 0 and rto + wrt > 0, :tolerable_downtime_undefined)
    |> add_if(rto > mtd and mtd > 0, :recovery_objective_exceeds_tolerable_downtime)
    |> add_if(rto + wrt > mtd and mtd > 0, :recovery_window_exceeds_tolerable_downtime)
    |> add_unless(flag(record, :contingent_work_recovery_planned), :contingent_work_unplanned)
    |> add_if(interval > rpo and rpo > 0, :backup_interval_exceeds_recovery_point)
    |> add_unless(flag(record, :backup_interval_within_rpo), :recovery_point_unproven)
    |> add_unless(flag(record, :recovery_cost_balanced), :recovery_cost_unbalanced)
    |> add_unless(flag(record, :resource_requirements_defined), :recovery_resources_undefined)
  end

  defp recovery_objective_reasons(reasons, _record), do: reasons

  defp recovery_strategy_reasons(reasons, %{kind: :recovery_strategy} = record) do
    strategy = Map.get(record, :site_strategy, :none)
    mtd = Map.get(record, :mtd_minutes, 0)
    response = Map.get(record, :site_response_minutes, 0)

    reasons
    |> add_if(strategy == :none, :site_strategy_undefined)
    |> add_if(
      strategy == :no_recovery and not flag(record, :site_cost_justified),
      :no_recovery_without_decision
    )
    |> add_if(
      strategy == :reciprocal and not flag(record, :partner_same_event_risk_assessed),
      :reciprocal_shared_event_unassessed
    )
    |> add_if(strategy == :cold and mtd > 0 and mtd <= 480, :cold_site_for_fast_function)
    |> add_if(response > mtd and mtd > 0, :site_response_exceeds_tolerable_downtime)
    |> add_unless(flag(record, :space_needs_defined), :recovery_space_undefined)
    |> add_unless(flag(record, :equipment_needs_defined), :recovery_equipment_undefined)
    |> add_unless(flag(record, :contingent_operations_planned), :contingent_operations_unplanned)
    |> add_unless(flag(record, :backup_arranged), :recovery_without_backup)
    |> add_unless(flag(record, :vital_records_covered), :vital_records_uncovered)
    |> add_unless(flag(record, :vendor_agreements_ready), :vendor_agreements_unready)
    |> add_unless(flag(record, :declaration_procedure_defined), :declaration_undefined)
    |> add_unless(flag(record, :notification_procedure_defined), :notification_undefined)
    |> add_unless(flag(record, :emergency_center_defined), :emergency_center_undefined)
    |> add_unless(flag(record, :senior_management_approval), :plan_without_senior_approval)
    |> add_unless(flag(record, :executive_team_named), :executive_team_unnamed)
    |> add_unless(flag(record, :management_team_named), :management_team_unnamed)
    |> add_unless(flag(record, :response_teams_named), :response_teams_unnamed)
    |> add_unless(flag(record, :business_units_represented), :business_units_unrepresented)
  end

  defp recovery_strategy_reasons(reasons, _record), do: reasons

  defp continuity_exercise_reasons(reasons, %{kind: :continuity_exercise} = record) do
    type = Map.get(record, :exercise_type, :none)

    reasons
    |> add_if(type == :none, :exercise_type_undefined)
    |> add_if(
      type in [:checklist, :walkthrough] and flag(record, :plan_validated),
      :paper_exercise_claimed_as_proof
    )
    |> add_unless(flag(record, :periodic_review_scheduled), :periodic_review_unscheduled)
    |> add_unless(flag(record, :change_triggered_review), :change_review_untriggered)
    |> add_unless(flag(record, :exercise_findings_fixed), :exercise_findings_open)
    |> add_unless(flag(record, :impact_analysis_refreshed_on_change), :impact_analysis_stale)
    |> add_unless(flag(record, :alternate_site_training), :alternate_site_untrained)
    |> add_unless(flag(record, :emergency_power_training), :emergency_power_untrained)
    |> add_unless(flag(record, :restorative_backup_training), :restorative_backup_untrained)
    |> add_unless(flag(record, :trained_substitutes_available), :no_trained_substitutes)
  end

  defp continuity_exercise_reasons(reasons, _record), do: reasons

  @deny_reasons [
    :attack_missed,
    :decoy_has_business_purpose,
    :monitoring_not_lawful,
    :notice_absent,
    :evidence_not_preserved,
    :custody_broken,
    :unqualified_privileged_use,
    :modification_before_clean_backup,
    :return_before_vector_closed,
    :return_without_owner_approval,
    :reimage_before_collection,
    :seizure_without_basis,
    :legal_hold_data_destroyed,
    :no_backup_no_recovery,
    :recovery_window_exceeds_tolerable_downtime,
    :recovery_without_backup
  ]

  defp decide(reasons) do
    cond do
      Enum.any?(reasons, &(&1 in @deny_reasons)) -> :deny
      reasons == [] -> :allow
      true -> :hold
    end
  end

  defp add_if(reasons, true, reason), do: reasons ++ [reason]
  defp add_if(reasons, false, _reason), do: reasons
  defp add_unless(reasons, true, _reason), do: reasons
  defp add_unless(reasons, false, reason), do: reasons ++ [reason]
end
