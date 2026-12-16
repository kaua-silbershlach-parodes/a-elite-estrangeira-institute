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
  """

  @stages [:rfi, :rfp, :rfq, :selection, :active]
  @complexities [:commodity, :complex]
  @changes [:none, :merger, :separation, :new_product, :new_technology]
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
         true <- boolean_map?(Map.get(request, :agreements, %{})),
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
         separation_revocation_required: Map.get(request, :major_change, :none) == :separation
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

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
      :licensed_software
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
    ]
  end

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
