defmodule AEliteEstrangeira.Illuminati.ThirdPartyGovernance do
  @moduledoc """
  Deterministic readiness decision for third-party products and services.

  Requirements are defined from confidentiality, integrity and
  availability priorities before any provider is reviewed, traced to
  obligations and communicated to the people who must act on them.
  Preventive controls require a detective counterpart because
  prevention can be bypassed. Procurement moves through information,
  proposal and quote stages without assuming unstated security.
  Partnership, interconnection, service, internal dependency and
  licensed software each require their governing agreement, with
  technical interconnection terms under the organizational agreement
  and internal operating levels supporting the external service
  level. Provider claims are verified, license use is compliant,
  total cost and integration are reviewed, and an exit path exists
  before adoption. Major change requires reassessment, and
  separation requires revocation before it can close.

  A cloud service is governed by its model and tenancy.
  Elastic capacity is provisioned only while needed and
  deprovisioned after, and a preconfigured image repeats
  its weaknesses at every provisioning until hardened
  and scanned. Multi-tenant sharing puts other consumers
  on the same host, and a hypervisor is not a firewall.
  Data residency and jurisdiction are known before data
  moves, because foreign law and foreign access follow
  the data. Contract rights are settled before signing:
  measurable service levels, audit and penetration test
  rights, ownership of data and backups, and termination
  return or destruction of every copy. A promised level
  never exceeds the provider level beneath it, monitoring
  has a named owner, loss of control is assessed with a
  containment plan, and deprovisioning proves the wipe
  and the deletion of backups rather than assuming them.

  Cloud guidance is assessed across fourteen domains in
  three groups: architecture, governing and operating.
  Governing covers enterprise risk, legal and electronic
  discovery, compliance and audit, information and data
  security, and interoperability and portability.
  Operating covers traditional security and continuity,
  data center operations, incident response, application
  security, encryption and key management, identity and
  access, virtualization and security as a service. A
  controls matrix maps the domains to controls and a
  consensus assessment questionnaire records the answers,
  because cloud differs from the traditional paradigm.
  Twelve recurring cloud threats are reviewed by name:
  data breach, weak identity and access, insecure
  interfaces, system and application flaws, account
  hijacking, malicious insiders, advanced persistent
  threats, data loss, insufficient diligence, abuse of
  service, denial of service and shared technology.
  """

  @stages [:rfi, :rfp, :rfq, :selection, :active]
  @complexities [:commodity, :complex]
  @changes [:none, :merger, :separation, :new_product, :new_technology]
  @cloud_models [:none, :iaas, :paas, :saas]
  @tenancies [:none, :single, :multi]
  @cloud_domain_groups %{
    architecture: [:cloud_architecture_framework],
    governing: [
      :governance_enterprise_risk,
      :legal_contracts_discovery,
      :compliance_audit_management,
      :information_data_security,
      :interoperability_portability
    ],
    operating: [
      :traditional_security_continuity,
      :data_center_operations,
      :incident_response,
      :application_security,
      :encryption_key_management,
      :identity_entitlement_access,
      :virtualization,
      :security_as_a_service
    ]
  }
  @cloud_domains @cloud_domain_groups |> Map.values() |> List.flatten()
  @cloud_threats [
    :data_breach,
    :weak_identity_access,
    :insecure_interfaces,
    :system_application_flaws,
    :account_hijacking,
    :malicious_insider,
    :advanced_persistent_threat,
    :data_loss,
    :insufficient_diligence,
    :service_abuse,
    :denial_of_service,
    :shared_technology
  ]
  @agreement_flags [
    partnership: :bpa,
    interconnection: :mou,
    service: :sla,
    internal_dependency: :ola,
    licensed_software: :ela
  ]

  @spec evaluate(map()) :: {:ok, map()} | {:error, :invalid_request}
  def evaluate(%{} = request) do
    with {:ok, cia} <- cia_priorities(Map.get(request, :cia_priorities)),
         true <- Map.get(request, :procurement_stage) in @stages,
         true <- Map.get(request, :complexity) in @complexities,
         true <- Map.get(request, :major_change, :none) in @changes,
         true <- Map.get(request, :cloud_service_model, :none) in @cloud_models,
         true <- Map.get(request, :tenancy, :none) in @tenancies,
         true <- valid_percent?(Map.get(request, :promised_availability_percent, 0)),
         true <- valid_percent?(Map.get(request, :provider_availability_percent, 0)),
         true <- boolean_map?(Map.get(request, :agreements, %{})),
         true <- catalog_subset?(Map.get(request, :cloud_domains_assessed, []), @cloud_domains),
         true <- catalog_subset?(Map.get(request, :cloud_threats_assessed, []), @cloud_threats),
         true <- boolean_flags?(request) do
      required = required_agreements(request)
      agreements = Map.get(request, :agreements, %{})
      missing_agreements = Enum.reject(required, &(Map.get(agreements, &1) == true))
      checks = readiness_checks(request, missing_agreements)
      missing = for {name, false} <- checks, do: name
      readiness = round(Enum.count(checks, fn {_name, ok} -> ok end) / length(checks) * 100)

      {:ok,
       %{
         decision: decision(request, missing),
         readiness_percent: readiness,
         cia_priorities: cia,
         dominant_priority: dominant_priority(cia),
         procurement_stage: request.procurement_stage,
         required_agreements: required,
         missing_agreements: missing_agreements,
         missing: missing,
         reassessment_required: Map.get(request, :major_change, :none) != :none,
         separation_revocation_required: Map.get(request, :major_change, :none) == :separation,
         cloud_service_model: Map.get(request, :cloud_service_model, :none),
         tenancy: Map.get(request, :tenancy, :none),
         cloud_domain_coverage_percent:
           coverage_percent(Map.get(request, :cloud_domains_assessed, []), @cloud_domains),
         cloud_threat_coverage_percent:
           coverage_percent(Map.get(request, :cloud_threats_assessed, []), @cloud_threats),
         missing_cloud_domains:
           @cloud_domains -- Enum.uniq(Map.get(request, :cloud_domains_assessed, [])),
         missing_cloud_threats:
           @cloud_threats -- Enum.uniq(Map.get(request, :cloud_threats_assessed, []))
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  @spec cloud_domain_groups() :: %{atom() => [atom()]}
  def cloud_domain_groups, do: @cloud_domain_groups

  @spec cloud_domains() :: [atom()]
  def cloud_domains, do: @cloud_domains

  @spec cloud_threats() :: [atom()]
  def cloud_threats, do: @cloud_threats

  defp catalog_subset?(values, catalog) when is_list(values) do
    length(values) <= length(catalog) and Enum.all?(values, &(&1 in catalog))
  end

  defp catalog_subset?(_values, _catalog), do: false

  defp coverage_percent(values, catalog) do
    round(length(Enum.uniq(values)) / length(catalog) * 100)
  end

  defp cia_priorities(%{} = cia) do
    priorities = Map.take(cia, [:confidentiality, :integrity, :availability])

    if map_size(priorities) == 3 and
         Enum.all?(priorities, fn {_name, value} ->
           is_integer(value) and value >= 1 and value <= 5
         end) do
      {:ok, priorities}
    else
      :error
    end
  end

  defp cia_priorities(_cia), do: :error

  defp boolean_map?(map) when is_map(map) do
    Enum.all?(map, fn {_key, value} -> is_boolean(value) end)
  end

  defp boolean_map?(_map), do: false

  defp boolean_flags?(request) do
    flags = [
      :requirements_defined_before_review,
      :requirements_traced,
      :requirements_communicated,
      :detective_counterpart,
      :security_controls_explicit,
      :claims_verified,
      :license_compliant,
      :total_cost_reviewed,
      :integration_reviewed,
      :exit_plan,
      :change_review_complete,
      :separation_revocation_complete,
      :partnership,
      :interconnection,
      :service,
      :internal_dependency,
      :licensed_software,
      :elastic_capacity,
      :deprovision_after_use,
      :preconfigured_image,
      :image_hardened,
      :image_scanned,
      :data_residency_known,
      :jurisdiction_reviewed,
      :residency_guaranteed,
      :audit_right,
      :penetration_test_right,
      :data_ownership,
      :backup_ownership,
      :termination_return,
      :termination_destruction,
      :sla_measurable,
      :sla_monitoring_assigned,
      :loss_of_control_assessed,
      :containment_plan,
      :deprovisioning_wipe_verified,
      :backups_deleted_verified,
      :contract_before_adoption,
      :sensitive_data,
      :controls_matrix_mapped,
      :assessment_questionnaire_completed
    ]

    Enum.all?(flags, fn flag ->
      value = Map.get(request, flag, false)
      is_boolean(value)
    end)
  end

  defp required_agreements(request) do
    base =
      for {flag, agreement} <- @agreement_flags,
          Map.get(request, flag, false),
          do: agreement

    if Map.get(request, :interconnection, false) do
      Enum.uniq(base ++ [:isa])
    else
      base
    end
  end

  defp readiness_checks(request, missing_agreements) do
    [
      requirements_defined_before_review:
        Map.get(request, :requirements_defined_before_review, false),
      requirements_traced: Map.get(request, :requirements_traced, false),
      requirements_communicated: Map.get(request, :requirements_communicated, false),
      detective_counterpart: Map.get(request, :detective_counterpart, false),
      security_controls_explicit: Map.get(request, :security_controls_explicit, false),
      claims_verified: Map.get(request, :claims_verified, false),
      license_compliant: Map.get(request, :license_compliant, false),
      total_cost_reviewed: Map.get(request, :total_cost_reviewed, false),
      integration_reviewed: Map.get(request, :integration_reviewed, false),
      exit_plan: Map.get(request, :exit_plan, false),
      agreements_complete: missing_agreements == [],
      change_review_complete:
        Map.get(request, :major_change, :none) == :none or
          Map.get(request, :change_review_complete, false),
      separation_revocation_complete:
        Map.get(request, :major_change, :none) != :separation or
          Map.get(request, :separation_revocation_complete, false)
    ] ++ cloud_checks(request)
  end

  defp valid_percent?(value), do: is_integer(value) and value >= 0 and value <= 100

  defp cloud_checks(%{cloud_service_model: model} = request) when model != :none do
    [
      contract_before_adoption: Map.get(request, :contract_before_adoption, false),
      data_residency_known: Map.get(request, :data_residency_known, false),
      jurisdiction_reviewed: Map.get(request, :jurisdiction_reviewed, false),
      residency_guaranteed:
        not Map.get(request, :sensitive_data, false) or
          Map.get(request, :residency_guaranteed, false),
      audit_right: Map.get(request, :audit_right, false),
      penetration_test_right: Map.get(request, :penetration_test_right, false),
      data_ownership: Map.get(request, :data_ownership, false),
      backup_ownership: Map.get(request, :backup_ownership, false),
      termination_return: Map.get(request, :termination_return, false),
      termination_destruction: Map.get(request, :termination_destruction, false),
      sla_measurable: Map.get(request, :sla_measurable, false),
      sla_monitoring_assigned: Map.get(request, :sla_monitoring_assigned, false),
      promised_within_provider:
        Map.get(request, :promised_availability_percent, 0) <=
          Map.get(request, :provider_availability_percent, 0),
      loss_of_control_assessed: Map.get(request, :loss_of_control_assessed, false),
      containment_plan: Map.get(request, :containment_plan, false),
      deprovisioning_wipe_verified: Map.get(request, :deprovisioning_wipe_verified, false),
      backups_deleted_verified: Map.get(request, :backups_deleted_verified, false),
      elastic_deprovisioned:
        not Map.get(request, :elastic_capacity, false) or
          Map.get(request, :deprovision_after_use, false),
      image_hardened:
        not Map.get(request, :preconfigured_image, false) or
          Map.get(request, :image_hardened, false),
      image_scanned:
        not Map.get(request, :preconfigured_image, false) or
          Map.get(request, :image_scanned, false),
      tenancy_declared: Map.get(request, :tenancy, :none) != :none,
      controls_matrix_mapped: Map.get(request, :controls_matrix_mapped, false),
      assessment_questionnaire_completed:
        Map.get(request, :assessment_questionnaire_completed, false),
      cloud_domains_complete:
        Enum.sort(Enum.uniq(Map.get(request, :cloud_domains_assessed, []))) ==
          Enum.sort(@cloud_domains),
      cloud_threats_complete:
        Enum.sort(Enum.uniq(Map.get(request, :cloud_threats_assessed, []))) ==
          Enum.sort(@cloud_threats)
    ]
  end

  defp cloud_checks(_request), do: []

  defp decision(request, missing) do
    cond do
      Map.get(request, :licensed_software, false) and
        not Map.get(request, :license_compliant, false) and
          request.procurement_stage in [:selection, :active] ->
        :reject

      missing == [] ->
        :approve

      true ->
        :hold
    end
  end

  defp dominant_priority(cia) do
    cia
    |> Enum.max_by(fn {_name, value} -> value end)
    |> elem(0)
  end
end
