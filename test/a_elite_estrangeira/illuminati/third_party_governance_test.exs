defmodule AEliteEstrangeira.Illuminati.ThirdPartyGovernanceTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.ThirdPartyGovernance

  defp ready_request do
    %{
      cia_priorities: %{confidentiality: 5, integrity: 4, availability: 3},
      procurement_stage: :selection,
      complexity: :complex,
      major_change: :none,
      partnership: true,
      interconnection: true,
      service: true,
      internal_dependency: true,
      licensed_software: true,
      agreements: %{bpa: true, mou: true, isa: true, sla: true, ola: true, ela: true},
      requirements_defined_before_review: true,
      requirements_traced: true,
      requirements_communicated: true,
      detective_counterpart: true,
      security_controls_explicit: true,
      claims_verified: true,
      license_compliant: true,
      total_cost_reviewed: true,
      integration_reviewed: true,
      exit_plan: true
    }
  end

  test "approves a fully governed third-party adoption" do
    assert {:ok, result} = ThirdPartyGovernance.evaluate(ready_request())
    assert result.decision == :approve
    assert result.readiness_percent == 100
    assert result.dominant_priority == :confidentiality
    assert result.required_agreements == [:bpa, :mou, :sla, :ola, :ela, :isa]
    assert result.missing == []
  end

  test "holds when requirements follow provider review or claims are unverified" do
    request =
      ready_request()
      |> Map.put(:requirements_defined_before_review, false)
      |> Map.put(:claims_verified, false)

    assert {:ok, result} = ThirdPartyGovernance.evaluate(request)
    assert result.decision == :hold
    assert :requirements_defined_before_review in result.missing
    assert :claims_verified in result.missing
  end

  test "interconnection requires organizational and technical agreements" do
    request = put_in(ready_request(), [:agreements, :isa], false)

    assert {:ok, result} = ThirdPartyGovernance.evaluate(request)
    assert result.decision == :hold
    assert result.missing_agreements == [:isa]
    assert :agreements_complete in result.missing
  end

  test "licensed software without compliance is rejected at selection" do
    request = Map.put(ready_request(), :license_compliant, false)

    assert {:ok, result} = ThirdPartyGovernance.evaluate(request)
    assert result.decision == :reject
  end

  test "separation requires review and revocation" do
    request = Map.put(ready_request(), :major_change, :separation)

    assert {:ok, result} = ThirdPartyGovernance.evaluate(request)
    assert result.decision == :hold
    assert result.reassessment_required
    assert result.separation_revocation_required
    assert :change_review_complete in result.missing
    assert :separation_revocation_complete in result.missing
  end

  test "rejects invalid priorities and stages" do
    assert {:error, :invalid_request} =
             ThirdPartyGovernance.evaluate(%{
               cia_priorities: %{confidentiality: 9, integrity: 1, availability: 1},
               procurement_stage: :selection,
               complexity: :complex
             })

    assert {:error, :invalid_request} = ThirdPartyGovernance.evaluate(%{})
  end
end
