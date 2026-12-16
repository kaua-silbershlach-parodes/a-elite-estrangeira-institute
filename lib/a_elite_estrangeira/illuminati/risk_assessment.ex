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
  and its controls were all reviewed. Identifiers are hashed only. Quantitative loss expectancy and the qualitative matrix share one appetite decision: excessive risk needs mitigation, avoidance, transfer or formal acceptance, and a control is justified only when its total cost is repaid without leaving residual risk excessive.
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

  @levels [:low, :medium, :high]
  @responses [:mitigate, :avoid, :transfer, :accept]
  @orientations [:threat, :vulnerability, :impact, :likelihood]
  @matrix %{
    low: %{low: 1, medium: 2, high: 3},
    medium: %{low: 2, medium: 3, high: 4},
    high: %{low: 3, medium: 4, high: 5}
  }

  @spec analyze(map()) :: {:ok, map()} | {:error, :invalid_request}
  def analyze(%{} = request) do
    with {:ok, asset_value} <- amount(request, :asset_value),
         {:ok, exposure} <- ratio(request, :exposure_factor),
         {:ok, rate} <- amount(request, :annual_rate),
         true <- Map.get(request, :likelihood_level) in @levels,
         true <- Map.get(request, :impact_level) in @levels,
         {:ok, appetite_ale} <- optional_amount(request, :appetite_ale),
         {:ok, appetite_score} <- optional_score(request, :appetite_score),
         true <- valid_treatment?(request) do
      sle = round2(asset_value * exposure)
      ale = round2(sle * rate)
      qualitative = @matrix[request.likelihood_level][request.impact_level]
      excessive = excessive?(ale, qualitative, appetite_ale, appetite_score)
      response = Map.get(request, :response)

      {:ok,
       %{
         single_loss_expectancy: sle,
         annualized_loss_expectancy: ale,
         qualitative_score: qualitative,
         excessive: excessive,
         decision_required: excessive and is_nil(response),
         response: response,
         response_valid: response_valid?(request, excessive),
         mitigation_orientations: orientations(request),
         control_economics: economics(request, ale, appetite_ale),
         confidence: confidence(request),
         false_precision_warning: confidence(request) == :low
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def analyze(_request), do: {:error, :invalid_request}

  defp amount(request, key) do
    case Map.get(request, key) do
      value when is_number(value) and value >= 0 -> {:ok, value}
      _ -> :error
    end
  end

  defp ratio(request, key) do
    case Map.get(request, key) do
      value when is_number(value) and value >= 0 and value <= 1 -> {:ok, value}
      _ -> :error
    end
  end

  defp optional_amount(request, key) do
    case Map.get(request, key) do
      nil -> {:ok, nil}
      value when is_number(value) and value >= 0 -> {:ok, value}
      _ -> :error
    end
  end

  defp optional_score(request, key) do
    case Map.get(request, key) do
      nil -> {:ok, nil}
      value when is_integer(value) and value >= 1 and value <= 5 -> {:ok, value}
      _ -> :error
    end
  end

  defp valid_treatment?(request) do
    response = Map.get(request, :response)
    confidence = Map.get(request, :confidence, :medium)

    (is_nil(response) or response in @responses) and confidence in @levels and
      valid_orientations?(Map.get(request, :mitigation_orientations, [])) and
      valid_control?(Map.get(request, :control)) and
      optional_map?(Map.get(request, :acceptance)) and
      optional_map?(Map.get(request, :transfer))
  end

  defp valid_orientations?(values) when is_list(values) do
    Enum.all?(values, &(&1 in @orientations))
  end

  defp valid_orientations?(_values), do: false

  defp optional_map?(nil), do: true
  defp optional_map?(value), do: is_map(value)

  defp valid_control?(nil), do: true

  defp valid_control?(
         %{capital_cost: capital, annual_cost: annual, ale_after: ale_after} = control
       ) do
    years = Map.get(control, :years, 1)

    Enum.all?([capital, annual, ale_after], &(is_number(&1) and &1 >= 0)) and
      is_number(years) and years > 0
  end

  defp valid_control?(_control), do: false

  defp excessive?(ale, qualitative, appetite_ale, appetite_score) do
    (not is_nil(appetite_ale) and ale > appetite_ale) or
      (not is_nil(appetite_score) and qualitative > appetite_score)
  end

  defp orientations(request) do
    request |> Map.get(:mitigation_orientations, []) |> Enum.uniq() |> Enum.sort()
  end

  defp response_valid?(_request, false), do: true

  defp response_valid?(request, true) do
    case Map.get(request, :response) do
      :mitigate -> orientations(request) != []
      :avoid -> true
      :transfer -> transfer_valid?(Map.get(request, :transfer))
      :accept -> acceptance_valid?(Map.get(request, :acceptance))
      _ -> false
    end
  end

  defp transfer_valid?(%{third_party: third_party, sla: sla}) do
    present?(third_party) and present?(sla)
  end

  defp transfer_valid?(_transfer), do: false

  defp acceptance_valid?(%{rationale: rationale, approver: approver, review_days: days}) do
    present?(rationale) and present?(approver) and is_integer(days) and days > 0
  end

  defp acceptance_valid?(_acceptance), do: false

  defp economics(request, ale, appetite_ale) do
    case Map.get(request, :control) do
      nil ->
        nil

      control ->
        years = Map.get(control, :years, 1)
        tco = round2(control.capital_cost + control.annual_cost * years)
        saving = round2(ale - control.ale_after)
        roi = if tco > 0, do: round2((saving * years - tco) / tco * 100), else: 0.0
        residual_excessive = not is_nil(appetite_ale) and control.ale_after > appetite_ale

        %{
          total_cost_of_ownership: tco,
          annual_saving: saving,
          roi_percent: roi,
          residual_excessive: residual_excessive,
          justified: saving > 0 and roi > 0 and not residual_excessive
        }
    end
  end

  defp confidence(request), do: Map.get(request, :confidence, :medium)

  defp hash_id(_value), do: nil
end
