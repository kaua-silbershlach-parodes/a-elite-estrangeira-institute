defmodule AEliteEstrangeira.Illuminati.RiskAssessmentTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.RiskAssessment

  @base %{
    asset_id: "asset-1",
    threat_id: "threat-1",
    vulnerability_applicable: true,
    threat_capability: 8,
    motivation: 8,
    exploitability: 8,
    countermeasure_strength: 0,
    system_impact: 6,
    data_impact: 10,
    due_care: %{asset_identified: true, impact_assessed: true, controls_reviewed: true}
  }

  test "applicable pair scores likelihood times the greater impact" do
    assert {:ok, result} = RiskAssessment.evaluate(@base)
    assert result.likelihood == 8.0
    assert result.impact == 10.0
    assert result.risk_score == 80.0
    assert result.band == :critical
    assert result.due_diligence_complete
    assert result.audit.accountability == :hash_only
    refute inspect(result) =~ "asset-1"
  end

  test "no applicable vulnerability means no risk for that pair" do
    assert {:ok, result} =
             RiskAssessment.evaluate(%{@base | vulnerability_applicable: false})

    assert result.risk_score == 0.0
    assert result.residual_score == 0.0
    assert result.band == :not_applicable
  end

  test "motivation and countermeasures move likelihood" do
    assert {:ok, low} = RiskAssessment.evaluate(%{@base | motivation: 2})

    assert {:ok, guarded} =
             RiskAssessment.evaluate(%{@base | countermeasure_strength: 10})

    assert low.likelihood < 8.0
    assert guarded.likelihood == 4.0
  end

  test "controls are prioritized inside the budget" do
    request =
      Map.merge(@base, %{
        budget: 10,
        controls: [
          %{category: :detective, domain: :technical, cost: 10, reduction: 10},
          %{category: :preventive, domain: :technical, cost: 5, reduction: 50},
          %{category: :recovery, domain: :administrative, cost: 5, reduction: 50}
        ]
      })

    assert {:ok, result} = RiskAssessment.evaluate(request)
    assert result.selected_controls == [:preventive, :recovery]
    assert result.selected_cost == 10
    assert result.residual_score == 20.0
    assert result.layered
    assert :deterrent in result.missing_categories
  end

  test "critical task repeated by the same operator requires rotation" do
    request =
      Map.merge(@base, %{
        critical: true,
        operator_id: "operator-1",
        previous_operator_id: "operator-1",
        due_care: %{asset_identified: true}
      })

    assert {:ok, result} = RiskAssessment.evaluate(request)
    assert result.rotation_required
    refute result.due_diligence_complete
    assert result.due_care_missing == [:impact_assessed, :controls_reviewed]
  end

  test "invalid shapes are rejected" do
    assert {:error, :invalid_request} =
             RiskAssessment.evaluate(%{@base | threat_capability: 11})

    assert {:error, :invalid_request} =
             RiskAssessment.evaluate(
               Map.put(@base, :controls, [
                 %{category: :magic, domain: :technical, cost: 1, reduction: 1}
               ])
             )

    assert {:error, :invalid_request} = RiskAssessment.evaluate("asset-1")
  end
end
