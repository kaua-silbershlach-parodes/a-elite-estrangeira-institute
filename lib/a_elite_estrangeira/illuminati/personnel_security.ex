defmodule AEliteEstrangeira.Illuminati.PersonnelSecurity do
  @moduledoc """
  Deterministic document and personnel security decision.

  Policy states what and why, stays high level and is
  reviewed on a schedule and whenever technology, lines
  of business, user behavior or the threat landscape
  change. Procedure states how, step by step, carries
  preventive and detective control points inside the
  process and stays in constant flux: recurring questions
  about a routine task mean a procedure is missing, and
  nobody is assumed to act as expected without being told
  and trained. A standard is compulsory and fixes uniform
  technology or parameters. A baseline is the specific
  technical implementation of a standard, such as exact
  hardening settings. A guideline only recommends, carries
  no penalty and becomes a standard only when proven
  benefit justifies making it mandatory.

  Personnel security runs before hiring, during the
  relationship and at separation, for employees and third
  parties alike. Screening depth matches role sensitivity,
  with employment and education history verified for all.
  Cross-training and job rotation keep critical knowledge
  out of a single head and surface fraud; mandatory
  vacation forces the rotation that would not otherwise
  happen. Acceptable use defines expected and prohibited
  behavior before discipline relies on it. Monitoring is
  announced, acknowledged, applied consistently, bounded
  by a defined expectation of privacy and lawful where it
  runs. Confidentiality duties protect both sides, and
  non-compete and non-solicitation limits stay scoped and
  enforceable instead of blocking a livelihood.

  Separation revokes every access in time, coordinated
  across people, security and supervision, with no access
  after notice except escorted, monitored and expiring.
  Security is a continual process of reassessment, never
  a tool purchase that ends the work.
  """

  @kinds [:document, :personnel, :separation]
  @document_types [:policy, :procedure, :standard, :baseline, :guideline]
  @boolean_fields [
    :review_scheduled,
    :review_triggers_defined,
    :states_what_why,
    :change_triggered,
    :new_policy_considered,
    :awareness_reinforced,
    :step_by_step,
    :supports_policy,
    :preventive_control_point,
    :detective_control_point,
    :kept_current,
    :staff_trained,
    :routine_questions,
    :procedure_exists,
    :mandatory,
    :uniform_technology,
    :specific_settings,
    :implements_standard,
    :tailored_to_organization,
    :penalty_applied,
    :proven_benefit,
    :promoted_to_standard,
    :promotion_approved,
    :third_party,
    :background_check_done,
    :history_verified,
    :scrutiny_matches_sensitivity,
    :third_party_scrutinized,
    :cross_trained,
    :knowledge_single_holder,
    :job_rotation,
    :mandatory_vacation,
    :aup_defines_expected,
    :aup_defines_prohibited,
    :aup_acknowledged,
    :monitoring_notice_signed,
    :monitoring_consistent,
    :privacy_expectation_defined,
    :monitoring_lawful,
    :nda_signed,
    :nda_protects_both,
    :non_compete_scoped,
    :enforceability_reviewed,
    :blocks_livelihood,
    :non_solicitation_employees,
    :non_solicitation_customers,
    :access_revoked,
    :revocation_timely,
    :coordinated_separation,
    :access_after_notice,
    :escorted_access,
    :monitored_access,
    :access_expiring,
    :for_cause,
    :termination_agreement,
    :ongoing_reassessment,
    :tool_purchase_only
  ]
  @max_records 64

  @spec evaluate(map()) :: {:ok, map()} | {:error, :invalid_request}
  def evaluate(%{} = request) do
    records = Map.get(request, :records)

    with true <- is_list(records) and records != [] and length(records) <= @max_records,
         true <- Enum.all?(records, &valid_record?/1) do
      evaluated = Enum.map(records, &evaluate_record/1)

      {:ok,
       %{
         records: evaluated,
         summary: %{
           total: length(evaluated),
           allowed: count_decision(evaluated, :allow),
           held: count_decision(evaluated, :hold),
           denied: count_decision(evaluated, :deny),
           documents: Enum.count(evaluated, &(&1.kind == :document)),
           personnel: Enum.count(evaluated, &(&1.kind == :personnel)),
           separations: Enum.count(evaluated, &(&1.kind == :separation))
         }
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  defp valid_record?(%{} = record) do
    kind = Map.get(record, :kind)
    document_type = Map.get(record, :document_type, :policy)

    kind in @kinds and document_type in @document_types and
      Enum.all?(@boolean_fields, fn field ->
        is_boolean(Map.get(record, field, false))
      end)
  end

  defp valid_record?(_record), do: false

  defp evaluate_record(%{kind: :document} = record) do
    reasons =
      case Map.get(record, :document_type, :policy) do
        :policy -> policy_reasons(record)
        :procedure -> procedure_reasons(record)
        :standard -> standard_reasons(record)
        :baseline -> baseline_reasons(record)
        :guideline -> guideline_reasons(record)
      end

    result(record, reasons, document_type: Map.get(record, :document_type, :policy))
  end

  defp evaluate_record(%{kind: :personnel} = record) do
    reasons =
      []
      |> add_unless(Map.get(record, :background_check_done, false), :screening_missing)
      |> add_unless(Map.get(record, :history_verified, false), :history_unverified)
      |> add_unless(
        Map.get(record, :scrutiny_matches_sensitivity, false),
        :scrutiny_mismatched
      )
      |> third_party_reasons(record)
      |> add_if(
        Map.get(record, :knowledge_single_holder, false) and
          not Map.get(record, :cross_trained, false),
        :knowledge_concentrated
      )
      |> add_unless(Map.get(record, :job_rotation, false), :rotation_missing)
      |> add_unless(Map.get(record, :mandatory_vacation, false), :vacation_not_required)
      |> add_unless(Map.get(record, :aup_defines_expected, false), :expected_use_undefined)
      |> add_unless(
        Map.get(record, :aup_defines_prohibited, false),
        :prohibited_use_undefined
      )
      |> add_unless(Map.get(record, :aup_acknowledged, false), :acceptable_use_unacknowledged)
      |> add_unless(
        Map.get(record, :monitoring_notice_signed, false),
        :monitoring_unannounced
      )
      |> add_unless(Map.get(record, :monitoring_consistent, false), :monitoring_inconsistent)
      |> add_unless(
        Map.get(record, :privacy_expectation_defined, false),
        :privacy_expectation_undefined
      )
      |> add_unless(Map.get(record, :monitoring_lawful, false), :monitoring_unlawful)
      |> add_unless(Map.get(record, :nda_signed, false), :confidentiality_unsigned)
      |> add_unless(Map.get(record, :nda_protects_both, false), :confidentiality_one_sided)
      |> add_unless(Map.get(record, :non_compete_scoped, false), :non_compete_unscoped)
      |> add_unless(
        Map.get(record, :enforceability_reviewed, false),
        :enforceability_unreviewed
      )
      |> add_if(Map.get(record, :blocks_livelihood, false), :blocks_livelihood)
      |> add_unless(
        Map.get(record, :non_solicitation_employees, false),
        :employee_solicitation_open
      )
      |> add_unless(
        Map.get(record, :non_solicitation_customers, false),
        :customer_solicitation_open
      )

    result(record, reasons, third_party: Map.get(record, :third_party, false))
  end

  defp evaluate_record(%{kind: :separation} = record) do
    escorted =
      Map.get(record, :escorted_access, false) and
        Map.get(record, :monitored_access, false) and
        Map.get(record, :access_expiring, false)

    reasons =
      []
      |> add_unless(Map.get(record, :access_revoked, false), :access_not_revoked)
      |> add_unless(Map.get(record, :revocation_timely, false), :revocation_late)
      |> add_unless(
        Map.get(record, :coordinated_separation, false),
        :separation_uncoordinated
      )
      |> add_if(
        Map.get(record, :access_after_notice, false) and not escorted,
        :access_after_notice
      )
      |> add_if(
        Map.get(record, :for_cause, false) and
          Map.get(record, :access_after_notice, false) and not escorted,
        :for_cause_access_open
      )
      |> add_unless(
        Map.get(record, :termination_agreement, false),
        :termination_agreement_missing
      )
      |> add_unless(
        Map.get(record, :ongoing_reassessment, false),
        :reassessment_missing
      )
      |> add_if(Map.get(record, :tool_purchase_only, false), :tool_purchase_only)

    result(record, reasons, for_cause: Map.get(record, :for_cause, false))
  end

  defp policy_reasons(record) do
    []
    |> add_unless(Map.get(record, :states_what_why, false), :what_why_missing)
    |> add_unless(Map.get(record, :review_scheduled, false), :review_unscheduled)
    |> add_unless(
      Map.get(record, :review_triggers_defined, false),
      :review_triggers_undefined
    )
    |> add_if(
      Map.get(record, :change_triggered, false) and
        not Map.get(record, :new_policy_considered, false),
      :change_without_policy_review
    )
    |> add_if(
      Map.get(record, :change_triggered, false) and
        not Map.get(record, :awareness_reinforced, false),
      :change_without_awareness
    )
  end

  defp procedure_reasons(record) do
    []
    |> add_unless(Map.get(record, :step_by_step, false), :steps_missing)
    |> add_unless(Map.get(record, :supports_policy, false), :policy_unsupported)
    |> add_unless(
      Map.get(record, :preventive_control_point, false) or
        Map.get(record, :detective_control_point, false),
      :control_point_missing
    )
    |> add_unless(Map.get(record, :kept_current, false), :procedure_stale)
    |> add_unless(Map.get(record, :staff_trained, false), :staff_untrained)
    |> add_if(
      Map.get(record, :routine_questions, false) and
        not Map.get(record, :procedure_exists, false),
      :procedure_needed
    )
  end

  defp standard_reasons(record) do
    []
    |> add_unless(Map.get(record, :mandatory, false), :standard_not_mandatory)
    |> add_unless(Map.get(record, :uniform_technology, false), :technology_not_uniform)
  end

  defp baseline_reasons(record) do
    []
    |> add_unless(Map.get(record, :specific_settings, false), :settings_unspecified)
    |> add_unless(Map.get(record, :implements_standard, false), :standard_unimplemented)
    |> add_unless(
      Map.get(record, :tailored_to_organization, false),
      :baseline_untailored
    )
  end

  defp guideline_reasons(record) do
    []
    |> add_if(Map.get(record, :mandatory, false), :guideline_mandatory)
    |> add_if(Map.get(record, :penalty_applied, false), :guideline_penalized)
    |> add_if(
      Map.get(record, :proven_benefit, false) and
        not Map.get(record, :promoted_to_standard, false),
      :promotion_pending
    )
    |> add_if(
      Map.get(record, :promoted_to_standard, false) and
        not Map.get(record, :promotion_approved, false),
      :promotion_unapproved
    )
  end

  defp third_party_reasons(reasons, record) do
    if Map.get(record, :third_party, false) do
      add_unless(
        reasons,
        Map.get(record, :third_party_scrutinized, false),
        :third_party_unscrutinized
      )
    else
      reasons
    end
  end

  defp result(record, reasons, extra) do
    Map.merge(
      %{
        kind: record.kind,
        decision: decide(reasons),
        reasons: reasons,
        score: max(0, 100 - 10 * length(reasons))
      },
      Map.new(extra)
    )
  end

  @deny_reasons [
    :guideline_penalized,
    :monitoring_unlawful,
    :blocks_livelihood,
    :access_not_revoked,
    :access_after_notice,
    :for_cause_access_open
  ]

  defp decide(reasons) do
    cond do
      Enum.any?(reasons, &(&1 in @deny_reasons)) -> :deny
      reasons == [] -> :allow
      true -> :hold
    end
  end

  defp count_decision(records, decision),
    do: Enum.count(records, &(&1.decision == decision))

  defp add_unless(reasons, true, _reason), do: reasons
  defp add_unless(reasons, false, reason), do: reasons ++ [reason]

  defp add_if(reasons, true, reason), do: reasons ++ [reason]
  defp add_if(reasons, false, _reason), do: reasons
end
