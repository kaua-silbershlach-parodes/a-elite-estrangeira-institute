defmodule AEliteEstrangeira.Illuminati.PersonnelSecurityTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.PersonnelSecurity

  defp document(type, overrides) do
    Map.merge(%{kind: :document, document_type: type}, overrides)
  end

  defp personnel(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :personnel,
        background_check_done: true,
        history_verified: true,
        scrutiny_matches_sensitivity: true,
        cross_trained: true,
        job_rotation: true,
        mandatory_vacation: true,
        aup_defines_expected: true,
        aup_defines_prohibited: true,
        aup_acknowledged: true,
        monitoring_notice_signed: true,
        monitoring_consistent: true,
        privacy_expectation_defined: true,
        monitoring_lawful: true,
        nda_signed: true,
        nda_protects_both: true,
        non_compete_scoped: true,
        enforceability_reviewed: true,
        non_solicitation_employees: true,
        non_solicitation_customers: true
      },
      overrides
    )
  end

  defp separation(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :separation,
        access_revoked: true,
        revocation_timely: true,
        coordinated_separation: true,
        termination_agreement: true,
        ongoing_reassessment: true
      },
      overrides
    )
  end

  test "reviewed policy with change triggers answered is allowed" do
    record =
      document(:policy, %{
        states_what_why: true,
        review_scheduled: true,
        review_triggers_defined: true,
        change_triggered: true,
        new_policy_considered: true,
        awareness_reinforced: true
      })

    assert {:ok, result} = PersonnelSecurity.evaluate(%{records: [record]})
    assert [%{decision: :allow, reasons: [], document_type: :policy}] = result.records
  end

  test "change without policy review or awareness is held" do
    record =
      document(:policy, %{
        states_what_why: true,
        review_scheduled: true,
        review_triggers_defined: true,
        change_triggered: true
      })

    assert {:ok, result} = PersonnelSecurity.evaluate(%{records: [record]})
    assert [%{decision: :hold, reasons: reasons}] = result.records
    assert :change_without_policy_review in reasons
    assert :change_without_awareness in reasons
  end

  test "procedure with control point and training is allowed" do
    record =
      document(:procedure, %{
        step_by_step: true,
        supports_policy: true,
        detective_control_point: true,
        kept_current: true,
        staff_trained: true,
        procedure_exists: true
      })

    assert {:ok, result} = PersonnelSecurity.evaluate(%{records: [record]})
    assert [%{decision: :allow, reasons: []}] = result.records
  end

  test "routine questions without a procedure are held" do
    record =
      document(:procedure, %{
        step_by_step: true,
        supports_policy: true,
        preventive_control_point: true,
        kept_current: true,
        staff_trained: true,
        routine_questions: true
      })

    assert {:ok, result} = PersonnelSecurity.evaluate(%{records: [record]})
    assert [%{decision: :hold, reasons: [:procedure_needed]}] = result.records
  end

  test "standard must be mandatory and uniform" do
    assert {:ok, allowed} =
             PersonnelSecurity.evaluate(%{
               records: [document(:standard, %{mandatory: true, uniform_technology: true})]
             })

    assert [%{decision: :allow}] = allowed.records

    assert {:ok, held} =
             PersonnelSecurity.evaluate(%{records: [document(:standard, %{})]})

    assert [%{decision: :hold, reasons: reasons}] = held.records
    assert :standard_not_mandatory in reasons
    assert :technology_not_uniform in reasons
  end

  test "baseline carries specific tailored settings" do
    record =
      document(:baseline, %{
        specific_settings: true,
        implements_standard: true,
        tailored_to_organization: true
      })

    assert {:ok, result} = PersonnelSecurity.evaluate(%{records: [record]})
    assert [%{decision: :allow, reasons: []}] = result.records
  end

  test "penalized guideline is denied" do
    record = document(:guideline, %{penalty_applied: true})

    assert {:ok, result} = PersonnelSecurity.evaluate(%{records: [record]})
    assert [%{decision: :deny, reasons: [:guideline_penalized]}] = result.records
  end

  test "proven guideline awaits promotion and approval" do
    assert {:ok, pending} =
             PersonnelSecurity.evaluate(%{
               records: [document(:guideline, %{proven_benefit: true})]
             })

    assert [%{decision: :hold, reasons: [:promotion_pending]}] = pending.records

    assert {:ok, promoted} =
             PersonnelSecurity.evaluate(%{
               records: [
                 document(:guideline, %{
                   proven_benefit: true,
                   promoted_to_standard: true,
                   promotion_approved: true
                 })
               ]
             })

    assert [%{decision: :allow, reasons: []}] = promoted.records
  end

  test "complete personnel record is allowed" do
    assert {:ok, result} = PersonnelSecurity.evaluate(%{records: [personnel()]})
    assert [%{decision: :allow, reasons: [], score: 100}] = result.records
    assert result.summary.personnel == 1
  end

  test "unscrutinized third party is held" do
    record = personnel(%{third_party: true})

    assert {:ok, result} = PersonnelSecurity.evaluate(%{records: [record]})
    assert [%{decision: :hold, reasons: [:third_party_unscrutinized]}] = result.records
  end

  test "concentrated knowledge without cross-training is held" do
    record = personnel(%{knowledge_single_holder: true, cross_trained: false})

    assert {:ok, result} = PersonnelSecurity.evaluate(%{records: [record]})
    assert [%{decision: :hold, reasons: [:knowledge_concentrated]}] = result.records
  end

  test "unlawful monitoring and blocked livelihood are denied" do
    record = personnel(%{monitoring_lawful: false, blocks_livelihood: true})

    assert {:ok, result} = PersonnelSecurity.evaluate(%{records: [record]})
    assert [%{decision: :deny, reasons: reasons}] = result.records
    assert :monitoring_unlawful in reasons
    assert :blocks_livelihood in reasons
  end

  test "timely coordinated separation is allowed" do
    assert {:ok, result} = PersonnelSecurity.evaluate(%{records: [separation()]})
    assert [%{decision: :allow, reasons: []}] = result.records
    assert result.summary.separations == 1
  end

  test "access after notice without escort is denied" do
    record = separation(%{access_after_notice: true, for_cause: true})

    assert {:ok, result} = PersonnelSecurity.evaluate(%{records: [record]})
    assert [%{decision: :deny, reasons: reasons}] = result.records
    assert :access_after_notice in reasons
    assert :for_cause_access_open in reasons
  end

  test "escorted monitored expiring access is allowed" do
    record =
      separation(%{
        access_after_notice: true,
        escorted_access: true,
        monitored_access: true,
        access_expiring: true
      })

    assert {:ok, result} = PersonnelSecurity.evaluate(%{records: [record]})
    assert [%{decision: :allow, reasons: []}] = result.records
  end

  test "unrevoked access is denied and tool purchase alone is held" do
    assert {:ok, denied} =
             PersonnelSecurity.evaluate(%{
               records: [separation(%{access_revoked: false})]
             })

    assert [%{decision: :deny, reasons: [:access_not_revoked]}] = denied.records

    assert {:ok, held} =
             PersonnelSecurity.evaluate(%{
               records: [separation(%{tool_purchase_only: true})]
             })

    assert [%{decision: :hold, reasons: [:tool_purchase_only]}] = held.records
  end

  test "invalid requests are rejected" do
    assert {:error, :invalid_request} = PersonnelSecurity.evaluate(%{records: []})
    assert {:error, :invalid_request} = PersonnelSecurity.evaluate(%{})

    assert {:error, :invalid_request} =
             PersonnelSecurity.evaluate(%{records: [%{kind: :unknown}]})

    assert {:error, :invalid_request} =
             PersonnelSecurity.evaluate(%{
               records: [document(:policy, %{review_scheduled: "yes"})]
             })
  end

  test "summary counts every kind and decision" do
    records = [
      document(:standard, %{mandatory: true, uniform_technology: true}),
      personnel(),
      separation(%{access_revoked: false})
    ]

    assert {:ok, result} = PersonnelSecurity.evaluate(%{records: records})
    assert result.summary.total == 3
    assert result.summary.allowed == 2
    assert result.summary.denied == 1
    assert result.summary.documents == 1
  end
end
