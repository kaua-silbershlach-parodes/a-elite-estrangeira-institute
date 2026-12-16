defmodule AEliteEstrangeira.Illuminati.AssetClassificationTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.AssetClassification

  defp awareness(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :awareness,
        policy_defined: true,
        role_relevant: true,
        ongoing: true,
        cadence_days: 30,
        social_engineering_covered: true,
        client_side_covered: true,
        reporting_route: true,
        metrics_tracked: true,
        management_support: true
      },
      overrides
    )
  end

  defp asset(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :information_asset,
        label: :confidential,
        regulated: :personal,
        location_known: true,
        categorized: true,
        owner_assigned: true,
        maintenance_defined: true,
        value_assessed: true,
        age_assessed: true,
        useful_life_assessed: true,
        personal_association_assessed: true,
        need_to_know: true,
        high_data_identified: true,
        containing_systems_known: true,
        access_paths_known: true
      },
      overrides
    )
  end

  test "complete awareness program is allowed" do
    assert {:ok, %{records: [%{decision: :allow, reasons: [], score: 100}]}} =
             AssetClassification.evaluate(%{records: [awareness()]})
  end

  test "annual awareness cadence is held" do
    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             AssetClassification.evaluate(%{records: [awareness(%{cadence_days: 365})]})

    assert :cadence_too_slow in reasons
  end

  test "training must be intensive and role scoped" do
    record = %{
      kind: :training,
      role: :developer,
      intensive: true,
      awareness_also_required: true,
      policy_defined: true
    }

    assert {:ok, %{records: [%{decision: :allow}]}} =
             AssetClassification.evaluate(%{records: [record]})

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             AssetClassification.evaluate(%{records: [%{record | role: :all_staff}]})

    assert :training_role_unscoped in reasons
  end

  test "situational awareness needs owner and fast refresh" do
    record = %{
      kind: :situational_awareness,
      formal_owner: true,
      refresh_on_change: true,
      cadence_days: 7
    }

    assert {:ok, %{records: [%{decision: :allow}]}} =
             AssetClassification.evaluate(%{records: [record]})

    assert {:ok, %{records: [%{decision: :hold, reasons: reasons}]}} =
             AssetClassification.evaluate(%{records: [%{record | cadence_days: 90}]})

    assert :situational_cadence_too_slow in reasons
  end

  test "classified regulated asset with full life cycle is allowed" do
    assert {:ok, %{records: [%{decision: :allow}], summary: %{high_label: 1, regulated: 1}}} =
             AssetClassification.evaluate(%{records: [asset()]})
  end

  test "high asset without need to know or owner is denied" do
    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             AssetClassification.evaluate(%{
               records: [asset(%{need_to_know: false, owner_assigned: false})]
             })

    assert :need_to_know_missing in reasons
    assert :owner_unassigned in reasons
  end

  test "distribution of classified data needs approval and agreement" do
    record = %{
      kind: :distribution,
      label: :secret,
      senior_approval: true,
      nda_on_file: true,
      need_to_know: true
    }

    assert {:ok, %{records: [%{decision: :allow}]}} =
             AssetClassification.evaluate(%{records: [record]})

    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             AssetClassification.evaluate(%{records: [%{record | nda_on_file: false}]})

    assert :nda_missing in reasons
  end

  test "legally compelled distribution is allowed without agreement" do
    record = %{kind: :distribution, label: :confidential, legally_compelled: true}

    assert {:ok, %{records: [%{decision: :allow}]}} =
             AssetClassification.evaluate(%{records: [record]})
  end

  test "ownership requires every role and program support" do
    record = %{
      kind: :ownership,
      business_owner: true,
      data_owner: true,
      system_owner: true,
      custodians: true,
      users_defined: true,
      funding_provided: true,
      staffing_provided: true,
      enforcement_defined: true,
      audit_program: true,
      violation_reports: true
    }

    assert {:ok, %{records: [%{decision: :allow}]}} =
             AssetClassification.evaluate(%{records: [record]})

    assert {:ok, %{records: [%{decision: :deny, reasons: reasons}]}} =
             AssetClassification.evaluate(%{records: [%{record | data_owner: false}]})

    assert :data_owner_missing in reasons
  end

  test "invalid requests are rejected" do
    assert {:error, :invalid_request} = AssetClassification.evaluate(%{records: []})

    assert {:error, :invalid_request} =
             AssetClassification.evaluate(%{records: [%{kind: :unknown}]})

    assert {:error, :invalid_request} =
             AssetClassification.evaluate(%{records: [asset(%{label: :unknown})]})

    assert {:error, :invalid_request} = AssetClassification.evaluate(%{})
    assert {:error, :invalid_request} = AssetClassification.evaluate(nil)
  end

  test "summary counts decisions" do
    records = [awareness(), asset(%{need_to_know: false}), awareness(%{ongoing: false})]

    assert {:ok, %{summary: %{total: 3, allowed: 1, held: 1, denied: 1}}} =
             AssetClassification.evaluate(%{records: records})
  end
end
