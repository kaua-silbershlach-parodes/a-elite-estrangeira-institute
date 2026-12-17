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

  defp cloud_request(overrides \\ %{}) do
    Map.merge(
      Map.merge(ready_request(), %{
        cloud_service_model: :iaas,
        tenancy: :multi,
        sensitive_data: true,
        elastic_capacity: true,
        deprovision_after_use: true,
        preconfigured_image: true,
        image_hardened: true,
        image_scanned: true,
        data_residency_known: true,
        jurisdiction_reviewed: true,
        residency_guaranteed: true,
        audit_right: true,
        penetration_test_right: true,
        data_ownership: true,
        backup_ownership: true,
        termination_return: true,
        termination_destruction: true,
        sla_measurable: true,
        sla_monitoring_assigned: true,
        promised_availability_percent: 99,
        provider_availability_percent: 99,
        loss_of_control_assessed: true,
        containment_plan: true,
        deprovisioning_wipe_verified: true,
        backups_deleted_verified: true,
        contract_before_adoption: true,
        controls_matrix_mapped: true,
        assessment_questionnaire_completed: true,
        cloud_domains_assessed: ThirdPartyGovernance.cloud_domains(),
        cloud_threats_assessed: ThirdPartyGovernance.cloud_threats()
      }),
      overrides
    )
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

  test "governed cloud adoption with residency and contract rights is approved" do
    assert {:ok, result} = ThirdPartyGovernance.evaluate(cloud_request())
    assert result.decision == :approve
    assert result.readiness_percent == 100
    assert result.cloud_service_model == :iaas
    assert result.tenancy == :multi
    assert result.missing == []
  end

  test "cloud promise above provider level is held" do
    request = cloud_request(%{promised_availability_percent: 100})

    assert {:ok, result} = ThirdPartyGovernance.evaluate(request)
    assert result.decision == :hold
    assert :promised_within_provider in result.missing
  end

  test "unknown residency and missing audit rights are held" do
    request =
      cloud_request(%{
        data_residency_known: false,
        jurisdiction_reviewed: false,
        residency_guaranteed: false,
        audit_right: false,
        penetration_test_right: false
      })

    assert {:ok, result} = ThirdPartyGovernance.evaluate(request)
    assert result.decision == :hold
    assert :data_residency_known in result.missing
    assert :residency_guaranteed in result.missing
    assert :audit_right in result.missing
    assert :penetration_test_right in result.missing
  end

  test "unhardened preconfigured image and undeleted backups are held" do
    request =
      cloud_request(%{
        image_hardened: false,
        image_scanned: false,
        deprovisioning_wipe_verified: false,
        backups_deleted_verified: false,
        termination_destruction: false
      })

    assert {:ok, result} = ThirdPartyGovernance.evaluate(request)
    assert result.decision == :hold
    assert :image_hardened in result.missing
    assert :image_scanned in result.missing
    assert :backups_deleted_verified in result.missing
    assert :termination_destruction in result.missing
  end

  test "elastic capacity kept after use and undeclared tenancy are held" do
    request = cloud_request(%{deprovision_after_use: false, tenancy: :none})

    assert {:ok, result} = ThirdPartyGovernance.evaluate(request)
    assert result.decision == :hold
    assert :elastic_deprovisioned in result.missing
    assert :tenancy_declared in result.missing
  end

  test "cloud guidance domains and threats are catalogued and complete" do
    assert length(ThirdPartyGovernance.cloud_domains()) == 14
    assert length(ThirdPartyGovernance.cloud_threats()) == 12
    assert length(ThirdPartyGovernance.cloud_domain_groups().architecture) == 1
    assert length(ThirdPartyGovernance.cloud_domain_groups().governing) == 5
    assert length(ThirdPartyGovernance.cloud_domain_groups().operating) == 8

    assert {:ok, result} = ThirdPartyGovernance.evaluate(cloud_request())
    assert result.cloud_domain_coverage_percent == 100
    assert result.cloud_threat_coverage_percent == 100
    assert result.missing_cloud_domains == []
    assert result.missing_cloud_threats == []
  end

  test "unmapped controls matrix and partial cloud guidance are held" do
    request =
      cloud_request(%{
        controls_matrix_mapped: false,
        assessment_questionnaire_completed: false,
        cloud_domains_assessed: [:cloud_architecture_framework],
        cloud_threats_assessed: [:data_breach, :denial_of_service]
      })

    assert {:ok, result} = ThirdPartyGovernance.evaluate(request)
    assert result.decision == :hold
    assert :controls_matrix_mapped in result.missing
    assert :assessment_questionnaire_completed in result.missing
    assert :cloud_domains_complete in result.missing
    assert :cloud_threats_complete in result.missing
    assert result.cloud_domain_coverage_percent == 7
    assert :virtualization in result.missing_cloud_domains
    assert :account_hijacking in result.missing_cloud_threats
  end

  test "unknown cloud domain or threat is rejected" do
    assert {:error, :invalid_request} =
             ThirdPartyGovernance.evaluate(cloud_request(%{cloud_domains_assessed: [:unknown]}))

    assert {:error, :invalid_request} =
             ThirdPartyGovernance.evaluate(cloud_request(%{cloud_threats_assessed: [:unknown]}))
  end

  test "invalid cloud model and percent are rejected" do
    assert {:error, :invalid_request} =
             ThirdPartyGovernance.evaluate(cloud_request(%{cloud_service_model: :unknown}))

    assert {:error, :invalid_request} =
             ThirdPartyGovernance.evaluate(cloud_request(%{promised_availability_percent: 101}))
  end
end
