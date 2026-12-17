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
    :incident_type
  ]
  @placements [:public, :internal]
  @incident_types [:criminal, :privacy, :termination, :operational]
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
    :custody_intact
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

  defp percent(_numerator, 0), do: nil
  defp percent(numerator, denominator), do: div(numerator * 100, denominator)

  defp valid_record?(%{kind: kind} = record) when kind in @kinds do
    Enum.all?(@boolean_fields, fn field ->
      value = Map.get(record, field, false)
      is_boolean(value)
    end) and
      Map.get(record, :placement, :internal) in @placements and
      Map.get(record, :incident_type, :operational) in @incident_types and
      level?(Map.get(record, :review_age_days, 0), 3650) and
      level?(Map.get(record, :replicas, 1), 100) and
      level?(Map.get(record, :clock_skew_seconds, 0), 86_400)
  end

  defp valid_record?(_record), do: false
  defp level?(value, max), do: is_integer(value) and value >= 0 and value <= max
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
  end

  defp preparation_reasons(reasons, _record), do: reasons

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

  @deny_reasons [
    :attack_missed,
    :decoy_has_business_purpose,
    :monitoring_not_lawful,
    :notice_absent,
    :evidence_not_preserved,
    :custody_broken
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
