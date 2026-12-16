defmodule AEliteEstrangeira.Illuminati.RightsPrivacyTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.RightsPrivacy

  defp personal_data(overrides \\ %{}) do
    Map.merge(
      %{
        kind: :personal_data,
        consent: true,
        purpose_limited: true,
        collection_limited: true,
        accurate: true,
        safeguards: true,
        accountable_owner: true,
        subject_access: true,
        correction_path: true,
        breach_monitoring: true,
        notification_plan: true,
        retention_days: 365,
        records_count: 10
      },
      overrides
    )
  end

  test "registered formal right is allowed" do
    assert {:ok, result} =
             RightsPrivacy.evaluate(%{
               records: [%{kind: :trademark, registered: true, filing_current: true}]
             })

    assert [%{decision: :allow, reasons: [], score: 100}] = result.records
    assert result.summary.allowed == 1
  end

  test "unregistered formal right is held" do
    assert {:ok, result} =
             RightsPrivacy.evaluate(%{records: [%{kind: :patent, registered: false}]})

    assert [%{decision: :hold, reasons: reasons}] = result.records
    assert :right_unregistered in reasons
    assert :filing_not_current in reasons
  end

  test "trade secret without secrecy measures is denied" do
    assert {:ok, result} =
             RightsPrivacy.evaluate(%{
               records: [%{kind: :trade_secret, secrecy_measures: false, need_to_know: true}]
             })

    assert [%{decision: :deny}] = result.records
  end

  test "guarded trade secret is allowed" do
    assert {:ok, result} =
             RightsPrivacy.evaluate(%{
               records: [%{kind: :trade_secret, secrecy_measures: true, need_to_know: true}]
             })

    assert [%{decision: :allow}] = result.records
  end

  test "software licence needs recorded terms and controlled distribution" do
    assert {:ok, result} =
             RightsPrivacy.evaluate(%{
               records: [%{kind: :software_license, license_terms_recorded: true}]
             })

    assert [%{decision: :hold, reasons: [:distribution_uncontrolled]}] = result.records
  end

  test "complete personal data record is allowed" do
    assert {:ok, result} = RightsPrivacy.evaluate(%{records: [personal_data()]})
    assert [%{decision: :allow, score: 100}] = result.records
    assert result.summary.personal_data == 1
  end

  test "personal data without lawful basis is denied" do
    assert {:ok, result} =
             RightsPrivacy.evaluate(%{records: [personal_data(%{consent: false})]})

    assert [%{decision: :deny, reasons: reasons}] = result.records
    assert :no_lawful_basis in reasons
  end

  test "lawful basis can stand without consent" do
    record = personal_data(%{consent: false, lawful_basis: true})
    assert {:ok, result} = RightsPrivacy.evaluate(%{records: [record]})
    assert [%{decision: :allow}] = result.records
  end

  test "unbounded retention is held" do
    assert {:ok, result} =
             RightsPrivacy.evaluate(%{records: [personal_data(%{retention_days: 0})]})

    assert [%{decision: :hold, reasons: [:retention_unbounded]}] = result.records
  end

  test "cross-border record needs jurisdiction and cooperation route" do
    record = personal_data(%{cross_border: true})
    assert {:ok, result} = RightsPrivacy.evaluate(%{records: [record]})
    assert [%{decision: :hold, reasons: reasons, cross_border: true}] = result.records
    assert :jurisdiction_unknown in reasons
    assert :no_cooperation_route in reasons
    assert result.summary.cross_border == 1
  end

  test "cross-border record with both routes is allowed" do
    record =
      personal_data(%{
        cross_border: true,
        jurisdiction_known: true,
        cooperation_route: true
      })

    assert {:ok, result} = RightsPrivacy.evaluate(%{records: [record]})
    assert [%{decision: :allow}] = result.records
  end

  test "missing breach readiness is held" do
    record = personal_data(%{breach_monitoring: false, notification_plan: false})
    assert {:ok, result} = RightsPrivacy.evaluate(%{records: [record]})
    assert [%{decision: :hold, reasons: reasons}] = result.records
    assert :breach_monitoring_missing in reasons
    assert :notification_plan_missing in reasons
  end

  test "summary counts every decision" do
    records = [
      %{kind: :copyright, license_terms_recorded: true, distribution_controlled: true},
      %{kind: :servicemark},
      %{kind: :trade_secret}
    ]

    assert {:ok, result} = RightsPrivacy.evaluate(%{records: records})

    assert result.summary == %{
             total: 3,
             allowed: 1,
             held: 1,
             denied: 1,
             cross_border: 0,
             personal_data: 0
           }
  end

  test "invalid requests are rejected" do
    assert {:error, :invalid_request} = RightsPrivacy.evaluate(%{})
    assert {:error, :invalid_request} = RightsPrivacy.evaluate(%{records: []})
    assert {:error, :invalid_request} = RightsPrivacy.evaluate(%{records: [%{kind: :unknown}]})
    assert {:error, :invalid_request} = RightsPrivacy.evaluate("records")

    assert {:error, :invalid_request} =
             RightsPrivacy.evaluate(%{
               records: [%{kind: :patent, registered: "yes"}]
             })
  end
end
