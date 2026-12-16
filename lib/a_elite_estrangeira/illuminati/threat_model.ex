defmodule AEliteEstrangeira.Illuminati.ThreatModel do
  @moduledoc """
  Deterministic threat model for one system boundary.

  Every entry names one of six threat categories and the attack
  type that exercises it. Risk exists only when a motivated and
  capable threat source, an applicable vulnerability and a
  reachable vector meet: remove any one and the score is zero,
  which is why limiting vectors and shrinking the attack surface
  reduce risk even before a vulnerability is fixed. Severity is
  scored in three groups, base, temporal and environmental, so
  patch and exploit availability and local conditions adjust the
  same base score instead of replacing it. Likelihood weighs
  motivation and capability against access complexity,
  authentication and deployed controls, and impact takes the
  greater of confidentiality, integrity and availability loss.
  Off-the-shelf and custom-developed products answer the same
  continuity questions, and custom work also requires agreed
  security requirements, a service level and source access.
  Resource exhaustion must fail closed, never open. Identifiers
  are hashed only.
  """

  @categories [
    :spoofing,
    :tampering,
    :repudiation,
    :information_disclosure,
    :denial_of_service,
    :elevation_of_privilege
  ]

  @attack_types [
    :buffer_overflow,
    :race_condition,
    :covert_channel,
    :spoofing,
    :man_in_the_middle,
    :social_engineering,
    :phishing,
    :emanations,
    :crafted_packets,
    :flooding,
    :resource_exhaustion,
    :malware
  ]

  @access_vectors %{network: 10, adjacent: 7, local: 4, physical: 2}
  @access_complexities %{low: 10, high: 4}
  @authentication_levels %{none: 10, single: 6, multiple: 3}
  @product_types [:off_the_shelf, :custom_developed]
  @failure_modes [:fail_open, :fail_closed]
  @max_entries 64

  @spec evaluate(map()) :: {:ok, map()} | {:error, :invalid_request}
  def evaluate(%{} = request) do
    entries = Map.get(request, :entries)

    with true <- is_list(entries) and entries != [] and length(entries) <= @max_entries,
         true <- Map.get(request, :product_type, :off_the_shelf) in @product_types,
         true <- boolean_flags?(request),
         true <- Enum.all?(entries, &valid_entry?/1) do
      scored = Enum.map(entries, &score_entry/1)
      present = scored |> Enum.map(& &1.category) |> Enum.uniq()
      missing_product_checks = product_checks(request)

      {:ok,
       %{
         entries: scored,
         prioritized: Enum.sort_by(scored, & &1.risk_score, :desc),
         highest_risk_score: scored |> Enum.map(& &1.risk_score) |> Enum.max(),
         mean_risk_score: mean(Enum.map(scored, & &1.risk_score)),
         reachable_count: Enum.count(scored, & &1.vector_reachable),
         applicable_count: Enum.count(scored, & &1.vulnerability_applicable),
         categories_present: Enum.filter(@categories, &(&1 in present)),
         categories_missing: @categories -- present,
         category_coverage_percent: round(length(present) / length(@categories) * 100),
         attack_surface: attack_surface(request, scored),
         product_type: Map.get(request, :product_type, :off_the_shelf),
         product_checks_missing: missing_product_checks,
         product_ready: missing_product_checks == [],
         fail_open_risk: Enum.any?(scored, & &1.fail_open_risk),
         audit: %{
           system_hash: hash_id(Map.get(request, :system_id)),
           accountability: :hash_only
         }
       }}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def evaluate(_request), do: {:error, :invalid_request}

  defp score_entry(entry) do
    base = base_score(entry)
    temporal = round2(base * factor(entry, :temporal_factor))
    environmental = round2(temporal * factor(entry, :environmental_factor))
    likelihood = likelihood(entry)
    impact = impact(entry)

    risk =
      if entry.vulnerability_applicable and entry.vector_reachable do
        round2(environmental * likelihood / 10)
      else
        0.0
      end

    %{
      category: entry.category,
      attack_type: Map.get(entry, :attack_type),
      vulnerability_applicable: entry.vulnerability_applicable,
      vector_reachable: entry.vector_reachable,
      base_score: base,
      temporal_score: temporal,
      environmental_score: environmental,
      likelihood: likelihood,
      impact: impact,
      risk_score: risk,
      band: band(risk),
      fail_open_risk:
        entry.category == :denial_of_service and
          Map.get(entry, :failure_mode, :fail_closed) == :fail_open
    }
  end

  defp base_score(entry) do
    access =
      (@access_vectors[entry.access_vector] + @access_complexities[entry.access_complexity] +
         @authentication_levels[entry.authentication]) / 3

    round2((access + impact(entry)) / 2)
  end

  defp likelihood(entry) do
    ease =
      (@access_vectors[entry.access_vector] + @access_complexities[entry.access_complexity] +
         @authentication_levels[entry.authentication]) / 3

    controls = Map.get(entry, :control_strength, 0)

    ((entry.threat_capability + entry.motivation + ease) / 3 * (1 - controls / 20))
    |> clamp()
    |> round2()
  end

  defp impact(entry) do
    [entry.confidentiality_impact, entry.integrity_impact, entry.availability_impact]
    |> Enum.max()
    |> Kernel.*(1.0)
  end

  defp attack_surface(request, scored) do
    entry_points = Map.get(request, :entry_points, length(scored))
    unnecessary = Map.get(request, :unnecessary_services, 0)

    %{
      entry_points: entry_points,
      unnecessary_services: unnecessary,
      reduction_required: unnecessary > 0,
      reachable_vectors: Enum.count(scored, & &1.vector_reachable)
    }
  end

  defp product_checks(request) do
    checks = [
      vendor_exit_plan: Map.get(request, :vendor_exit_plan, false),
      missing_feature_plan: Map.get(request, :missing_feature_plan, false),
      support_available: Map.get(request, :support_available, false)
    ]

    checks =
      if Map.get(request, :product_type, :off_the_shelf) == :custom_developed do
        checks ++
          [
            security_requirements_agreed: Map.get(request, :security_requirements_agreed, false),
            service_level_agreed: Map.get(request, :service_level_agreed, false),
            source_code_provided: Map.get(request, :source_code_provided, false)
          ]
      else
        checks
      end

    for {name, false} <- checks, do: name
  end

  defp valid_entry?(%{} = entry) do
    entry.category in @categories and
      Map.get(entry, :attack_type, :malware) in @attack_types and
      is_boolean(Map.get(entry, :vulnerability_applicable)) and
      is_boolean(Map.get(entry, :vector_reachable)) and
      Map.has_key?(@access_vectors, Map.get(entry, :access_vector)) and
      Map.has_key?(@access_complexities, Map.get(entry, :access_complexity)) and
      Map.has_key?(@authentication_levels, Map.get(entry, :authentication)) and
      Map.get(entry, :failure_mode, :fail_closed) in @failure_modes and
      Enum.all?(
        [
          :threat_capability,
          :motivation,
          :confidentiality_impact,
          :integrity_impact,
          :availability_impact
        ],
        &score?(Map.get(entry, &1))
      ) and
      score?(Map.get(entry, :control_strength, 0)) and
      factor?(Map.get(entry, :temporal_factor, 1)) and
      factor?(Map.get(entry, :environmental_factor, 1))
  end

  defp valid_entry?(_entry), do: false

  defp boolean_flags?(request) do
    flags = [
      :vendor_exit_plan,
      :missing_feature_plan,
      :support_available,
      :security_requirements_agreed,
      :service_level_agreed,
      :source_code_provided
    ]

    counts = [:entry_points, :unnecessary_services]

    Enum.all?(flags, &is_boolean(Map.get(request, &1, false))) and
      Enum.all?(counts, fn key ->
        value = Map.get(request, key, 0)
        is_integer(value) and value >= 0
      end)
  end

  defp score?(value), do: is_number(value) and value >= 0 and value <= 10
  defp factor?(value), do: is_number(value) and value >= 0 and value <= 1
  defp factor(entry, key), do: Map.get(entry, key, 1)

  defp band(score) when score >= 7.5, do: :critical
  defp band(score) when score >= 5, do: :high
  defp band(score) when score >= 2.5, do: :medium
  defp band(score) when score > 0, do: :low
  defp band(_score), do: :none

  defp mean(values), do: round2(Enum.sum(values) / length(values))
  defp clamp(value), do: value |> max(0.0) |> min(10.0)
  defp round2(value), do: Float.round(value * 1.0, 2)

  defp hash_id(value) when is_binary(value) do
    :crypto.hash(:sha256, value)
    |> Base.encode16(case: :lower)
    |> binary_part(0, 32)
  end

  defp hash_id(_value), do: nil
end
