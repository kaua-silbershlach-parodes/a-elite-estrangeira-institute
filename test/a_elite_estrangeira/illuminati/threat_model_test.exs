defmodule AEliteEstrangeira.Illuminati.ThreatModelTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.ThreatModel

  defp entry(overrides \\ %{}) do
    Map.merge(
      %{
        category: :spoofing,
        attack_type: :man_in_the_middle,
        threat_capability: 8,
        motivation: 7,
        vulnerability_applicable: true,
        vector_reachable: true,
        access_vector: :network,
        access_complexity: :low,
        authentication: :none,
        confidentiality_impact: 9,
        integrity_impact: 6,
        availability_impact: 3
      },
      overrides
    )
  end

  defp request(overrides \\ %{}) do
    Map.merge(
      %{
        system_id: "system-1",
        product_type: :off_the_shelf,
        vendor_exit_plan: true,
        missing_feature_plan: true,
        support_available: true,
        entry_points: 4,
        unnecessary_services: 0,
        entries: [entry()]
      },
      overrides
    )
  end

  test "scores a reachable applicable threat and hashes the system" do
    assert {:ok, result} = ThreatModel.evaluate(request())
    assert result.highest_risk_score > 0
    assert result.product_ready
    assert result.categories_present == [:spoofing]
    assert result.category_coverage_percent == 17
    assert byte_size(result.audit.system_hash) == 32
    refute result.audit.system_hash == "system-1"
  end

  test "no reachable vector means no risk even with threat and vulnerability" do
    assert {:ok, result} =
             ThreatModel.evaluate(request(%{entries: [entry(%{vector_reachable: false})]}))

    assert result.highest_risk_score == 0.0
    assert hd(result.entries).band == :none
  end

  test "no applicable vulnerability means no risk" do
    assert {:ok, result} =
             ThreatModel.evaluate(
               request(%{entries: [entry(%{vulnerability_applicable: false})]})
             )

    assert result.highest_risk_score == 0.0
  end

  test "temporal and environmental factors adjust the base score" do
    assert {:ok, result} =
             ThreatModel.evaluate(
               request(%{entries: [entry(%{temporal_factor: 0.5, environmental_factor: 0.5})]})
             )

    scored = hd(result.entries)
    assert scored.temporal_score == Float.round(scored.base_score * 0.5, 2)
    assert scored.environmental_score == Float.round(scored.temporal_score * 0.5, 2)
  end

  test "controls lower likelihood and unnecessary services require reduction" do
    assert {:ok, open} = ThreatModel.evaluate(request())

    assert {:ok, guarded} =
             ThreatModel.evaluate(
               request(%{entries: [entry(%{control_strength: 10})], unnecessary_services: 2})
             )

    assert hd(guarded.entries).likelihood < hd(open.entries).likelihood
    assert guarded.attack_surface.reduction_required
  end

  test "custom developed products require requirements, service level and source" do
    assert {:ok, result} = ThreatModel.evaluate(request(%{product_type: :custom_developed}))
    refute result.product_ready
    assert :security_requirements_agreed in result.product_checks_missing
    assert :service_level_agreed in result.product_checks_missing
    assert :source_code_provided in result.product_checks_missing
  end

  test "denial of service that fails open is flagged" do
    dos =
      entry(%{
        category: :denial_of_service,
        attack_type: :resource_exhaustion,
        failure_mode: :fail_open,
        availability_impact: 10
      })

    assert {:ok, result} = ThreatModel.evaluate(request(%{entries: [dos]}))
    assert result.fail_open_risk
    assert hd(result.entries).fail_open_risk
  end

  test "prioritizes the highest risk entry first" do
    low = entry(%{category: :repudiation, threat_capability: 1, motivation: 1})

    assert {:ok, result} = ThreatModel.evaluate(request(%{entries: [low, entry()]}))
    assert hd(result.prioritized).category == :spoofing
  end

  test "rejects invalid categories, scores and empty models" do
    assert {:error, :invalid_request} =
             ThreatModel.evaluate(request(%{entries: [entry(%{category: :luck})]}))

    assert {:error, :invalid_request} =
             ThreatModel.evaluate(request(%{entries: [entry(%{motivation: 11})]}))

    assert {:error, :invalid_request} = ThreatModel.evaluate(request(%{entries: []}))
    assert {:error, :invalid_request} = ThreatModel.evaluate("system-1")
  end
end
