defmodule AEliteEstrangeira.Illuminati.CompliancePolicyTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.CompliancePolicy

  defp payment(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :payment_scope,
        processes_payment_data: true,
        segmented: true,
        firewall_maintained: true,
        vendor_defaults_removed: true,
        stored_data_protected: true,
        transmission_encrypted: true,
        malware_protection: true,
        secure_development: true,
        need_to_know: true,
        authenticated_access: true,
        physical_access_restricted: true,
        access_tracked: true,
        security_tested: true,
        personnel_policy: true,
        assessed_compliant: true
      },
      overrides
    )
  end

  defp ethics(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :ethics_decision,
        protects_society: true,
        honest: true,
        legal: true,
        stakeholder_notice: true,
        contracts_observed: true,
        competent: true,
        diligent: true,
        preserves_trust: true,
        advances_profession: true,
        maintains_competence: true
      },
      overrides
    )
  end

  defp policy(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :policy,
        level: :local,
        purpose: true,
        related_documents: true,
        cancellation: true,
        background: true,
        scope_defined: true,
        statement: true,
        responsibility: true,
        ownership: true,
        known_to_staff: true,
        understood_by_staff: true,
        acknowledged_current_version: true,
        tailored_to_context: true,
        directive_only: true,
        preventive_control: true,
        enforcement_expected: true,
        tightens_higher_requirement: true
      },
      overrides
    )
  end

  test "segmented payment scope with twelve controls is allowed" do
    assert {:ok, result} = CompliancePolicy.evaluate(%{records: [payment()]})
    assert [%{decision: :allow, reasons: [], score: 100, in_scope: true}] = result.records
    assert result.summary.payment_scope == 1
  end

  test "out of scope system still needs segmentation" do
    record = payment(%{processes_payment_data: false, segmented: false})
    assert {:ok, result} = CompliancePolicy.evaluate(%{records: [record]})
    assert [%{decision: :hold, reasons: [:scope_unsegmented], in_scope: false}] = result.records
  end

  test "unprotected stored payment data is denied" do
    assert {:ok, result} =
             CompliancePolicy.evaluate(%{records: [payment(%{stored_data_protected: false})]})

    assert [%{decision: :deny, reasons: reasons}] = result.records
    assert :stored_data_unprotected in reasons
  end

  test "vendor defaults and unencrypted transmission are denied" do
    record = payment(%{vendor_defaults_removed: false, transmission_encrypted: false})
    assert {:ok, result} = CompliancePolicy.evaluate(%{records: [record]})
    assert [%{decision: :deny, reasons: reasons}] = result.records
    assert :vendor_defaults_present in reasons
    assert :transmission_unencrypted in reasons
  end

  test "compliance claim without testing is held" do
    assert {:ok, result} =
             CompliancePolicy.evaluate(%{records: [payment(%{security_tested: false})]})

    assert [%{decision: :hold, reasons: reasons}] = result.records
    assert :security_untested in reasons
    assert :compliance_without_testing in reasons
  end

  test "ethical decision inside competence is allowed" do
    assert {:ok, result} = CompliancePolicy.evaluate(%{records: [ethics()]})
    assert [%{decision: :allow, score: 100}] = result.records
  end

  test "retaliation and unauthorized access are denied" do
    record = ethics(%{retaliation: true, unauthorized_access: true})
    assert {:ok, result} = CompliancePolicy.evaluate(%{records: [record]})
    assert [%{decision: :deny, reasons: reasons}] = result.records
    assert :retaliation in reasons
    assert :unauthorized_access in reasons
  end

  test "undisclosed conflict of interest is denied" do
    assert {:ok, result} =
             CompliancePolicy.evaluate(%{records: [ethics(%{conflict_of_interest: true})]})

    assert [%{decision: :deny, reasons: reasons}] = result.records
    assert :conflict_undisclosed in reasons
    assert :conflict_unseparated in reasons
  end

  test "disclosed and separated conflict can proceed" do
    record =
      ethics(%{
        conflict_of_interest: true,
        conflict_disclosed: true,
        conflict_separated: true
      })

    assert {:ok, result} = CompliancePolicy.evaluate(%{records: [record]})
    assert [%{decision: :allow}] = result.records
  end

  test "gray area needs sanitized review with canon cited" do
    assert {:ok, result} =
             CompliancePolicy.evaluate(%{records: [ethics(%{gray_area: true})]})

    assert [%{decision: :hold, reasons: reasons, gray_area: true}] = result.records
    assert :no_ethics_review in reasons
    assert :case_unsanitized in reasons
    assert :canon_uncited in reasons
  end

  test "complete tightened local policy is allowed" do
    assert {:ok, result} = CompliancePolicy.evaluate(%{records: [policy()]})
    assert [%{decision: :allow, level: :local}] = result.records
  end

  test "lower policy cannot waive a higher requirement" do
    assert {:ok, result} =
             CompliancePolicy.evaluate(%{
               records: [policy(%{waives_higher_requirement: true})]
             })

    assert [%{decision: :deny, reasons: [:waives_higher_requirement]}] = result.records
  end

  test "copied unknown policy with missing components is held" do
    record =
      policy(%{
        purpose: false,
        ownership: false,
        known_to_staff: false,
        tailored_to_context: false
      })

    assert {:ok, result} = CompliancePolicy.evaluate(%{records: [record]})
    assert [%{decision: :hold, reasons: reasons}] = result.records
    assert :purpose_missing in reasons
    assert :ownership_missing in reasons
    assert :policy_unknown in reasons
    assert :policy_copied in reasons
  end

  test "directive alone cannot carry expected enforcement" do
    assert {:ok, result} =
             CompliancePolicy.evaluate(%{records: [policy(%{preventive_control: false})]})

    assert [%{decision: :hold, reasons: [:directive_without_prevention]}] = result.records
  end

  test "summary counts every kind and decision" do
    records = [payment(), ethics(%{piracy: true}), policy(%{statement: false})]
    assert {:ok, result} = CompliancePolicy.evaluate(%{records: records})

    assert result.summary == %{
             total: 3,
             allowed: 1,
             held: 1,
             denied: 1,
             payment_scope: 1,
             ethics_decisions: 1,
             policies: 1
           }
  end

  test "invalid requests are rejected" do
    assert {:error, :invalid_request} = CompliancePolicy.evaluate(%{})
    assert {:error, :invalid_request} = CompliancePolicy.evaluate(%{records: []})
    assert {:error, :invalid_request} = CompliancePolicy.evaluate(%{records: [%{kind: :unknown}]})

    assert {:error, :invalid_request} =
             CompliancePolicy.evaluate(%{records: [policy(%{level: :global})]})

    assert {:error, :invalid_request} =
             CompliancePolicy.evaluate(%{records: [payment(%{segmented: "yes"})]})
  end
end
