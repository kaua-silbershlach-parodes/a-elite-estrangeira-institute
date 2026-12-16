defmodule AEliteEstrangeira.Illuminati.RiskAssessment do
  @moduledoc """
  Deterministic risk score for one threat and vulnerability pair.

  Risk exists only when the vulnerability applies to the asset.
  Likelihood weighs threat capability, motivation and exploitability
  against existing countermeasures. Impact takes the greater of the
  system and data impact. Controls are classified by category and
  domain, then prioritized inside a fixed budget so the residual
  score shows what the chosen controls actually buy. A critical
  task handled again by the same operator requires duty rotation,
  and due diligence is complete only when the asset, its impact
  and its controls were all reviewed. Identifiers are hashed only.
  """

  @categories [:preventive, :detective, :corrective, :deterrent, :recovery, :compensating]
  @domains [:administrative, :technical, :physical]
  @due_care_checks [:asset_identified, :impact_assessed, :controls_reviewed]
  @max_controls 32

  @spec evaluate(map()) :: {:ok, map()} | {:error, :invalid_request}
  def evaluate(%{} = request) do
    applicable = Map.get(request, :vulnerability_applicable)
    controls = Map.get(request, :controls, [])
    budget = Map.get(request, :budget, 0)
    critical = Map.get(request, :critical, false)
    due_care = Map.get(request, :due_care, %{})

    with {:ok, capability} <- score(request, :threat_capability),
         {:ok, motivation} <- score(request, :motivation),
         {:ok, exploitability} <- score(request, :exploitability),
         {:ok, countermeasures} <- score(request, :countermeasure_strength, 0),
         {:ok, system_impact} <- score(request, :system_impact),
         {:ok, data_impact} <- score(request, :data_impact),
         true <- is_boolean(applicable),
         true <- is_boolean(critical),
         true <- is_number(budget) and budget >= 0,
         true <- is_map(due_care),
         true <- valid_controls?(controls) do
      likelihood =
        ((capability + motivation + exploitability) / 3 * (1 - countermeasures / 20))
        |> clamp()
        |> round2()

      impact = max(system_impact, data_impact) * 1.0
      risk_score = if applicable, do: round2(likelihood * impact), else: 0.0
      selected = select_controls(controls, budget)

      residual =
        Enum.reduce(selected, risk_score, fn control, acc ->
          acc * (1 - control.reduction / 100)
        end)
        |> round2()

      present_categories =
        controls |> Enum.map(& &1.category) |> Enum.uniq() |> Enum.sort()

      missing_checks =
        Enum.reject(@due_care_checks, &(Map.get(due_care, &1) == true))

      operator = Map.get(request, :operator_id)
      previous = Map.get(request, :previous_operator_id)

      {:ok,
       %{
         applicable: applicable,
         likelihood: likelihood,
         impact: impact,
         risk_score: risk_score,
         band: band(risk_score, applicable),
         residual_score: residual,
         residual_band: band(residual, applicable),
         selected_controls: Enum.map(selected, & &1.category),
         selected_cost: selected |> Enum.map(& &1.cost) |> Enum.sum(),
         control_categories: present_categories,
         missing_categories: Enum.sort(@categories -- present_categories),
         layered: length(present_categories) >= 3,
         rotation_required: critical and present?(operator) and operator == previous,
         due_diligence_complete: missing_checks == [],
         due_care_missing: missing_checks,
         audit: %{
           asset_hash: hash_id(Map.get(request, :asset_id)),
           threat_hash: hash_id(Map.get(request, :threat_id)),
           accountability: :hash_only
         }
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  defp score(request, key, default \\ nil) do
    case Map.get(request, key, default) do
      value when is_number(value) and value >= 0 and value <= 10 -> {:ok, value}
      _ -> :error
    end
  end

  defp valid_controls?(controls) when is_list(controls) and length(controls) <= @max_controls do
    Enum.all?(controls, fn
      %{category: category, domain: domain, cost: cost, reduction: reduction} ->
        category in @categories and domain in @domains and is_number(cost) and
          cost >= 0 and is_number(reduction) and reduction >= 0 and reduction <= 100

      _ ->
        false
    end)
  end

  defp valid_controls?(_controls), do: false

  defp select_controls(controls, budget) do
    controls
    |> Enum.sort_by(fn control -> control.reduction / max(control.cost, 1) end, :desc)
    |> Enum.reduce({[], 0}, fn control, {selected, spent} ->
      if spent + control.cost <= budget do
        {selected ++ [control], spent + control.cost}
      else
        {selected, spent}
      end
    end)
    |> elem(0)
  end

  defp band(_score, false), do: :not_applicable
  defp band(score, true) when score >= 60, do: :critical
  defp band(score, true) when score >= 30, do: :high
  defp band(score, true) when score >= 10, do: :medium
  defp band(_score, true), do: :low

  defp clamp(value), do: value |> max(0.0) |> min(10.0)

  defp round2(value), do: Float.round(value * 1.0, 2)

  defp present?(value), do: is_binary(value) and String.trim(value) != ""

  defp hash_id(value) when is_binary(value) do
    :crypto.hash(:sha256, value)
    |> Base.encode16(case: :lower)
    |> binary_part(0, 32)
  end

  defp hash_id(_value), do: nil
end
