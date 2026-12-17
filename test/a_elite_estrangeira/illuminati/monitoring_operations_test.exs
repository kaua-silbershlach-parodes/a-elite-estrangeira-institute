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
        templates_ready: true
      })

    assert ready.decision == :allow

    unready = ok!(%{kind: :incident_preparation})
    assert length(unready.reasons) == 5
    assert unready.score == 50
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

  test "invalid records are rejected" do
    assert MonitoringOperations.evaluate(%{kind: :unknown}) == {:error, :invalid_request}

    assert MonitoringOperations.evaluate(%{kind: :siem, review_current: "yes"}) ==
             {:error, :invalid_request}

    assert MonitoringOperations.evaluate("nope") == {:error, :invalid_request}
  end
end
