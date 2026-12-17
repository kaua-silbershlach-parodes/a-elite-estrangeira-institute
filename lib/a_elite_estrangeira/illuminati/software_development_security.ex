defmodule AEliteEstrangeira.Illuminati.SoftwareDevelopmentSecurity do
  @moduledoc """
  Deterministic software development security decision.

  Security is planned from initiation, not retrofitted
  after delivery pressure has already fixed the design.
  The goals stay confidentiality, integrity and
  availability for both data and software, and a late
  security requirement is a finding because retrofits
  leave incomplete controls, clumsy interfaces, poor
  performance and higher cost. Developers and security
  specialists decide together; neither side alone sees
  the whole risk, and a release date never proves that
  security features work.

  Process maturity grows in five named levels, from
  ad hoc heroics to continuous improvement driven by
  measured feedback. The level informs honest estimates
  of cost, duration and final quality; it never replaces
  testing the product that was actually built.

  Sequential delivery closes each phase before the next
  begins and allows rework one phase back, with
  verification against the specification kept separate
  from validation against the real mission. Spiral
  delivery repeats widening cycles driven by project
  risk: risks are scored by impact and likelihood,
  prioritized, mitigated, and reviewed with committed
  stakeholders at every anchor point. A prototype is a
  disposable working model or mock-up that proves a
  concept through frequent feedback; when cost or
  viability fails, abandoning it is a correct outcome,
  and only validated behavior is promoted.
  """

  @phases [
    :initiation_and_planning,
    :requirements_definition,
    :design_specification,
    :development_and_documentation,
    :testing_evaluation_acceptance
  ]

  @methodologies [
    :waterfall,
    :spiral,
    :prototyping,
    :rapid_application_development,
    :agile,
    :extreme_programming,
    :scrum
  ]

  @boolean_fields [
    :security_from_initiation,
    :confidentiality_goal,
    :integrity_goal,
    :availability_goal,
    :developer_security_collaboration,
    :security_tested_before_release,
    :requirements_verified,
    :mission_validated,
    :stakeholders_committed,
    :risks_reviewed_this_cycle,
    :mitigation_planned,
    :feedback_collected,
    :concept_proven,
    :viable_cost
  ]

  def lifecycle_phases, do: @phases
  def methodologies, do: @methodologies

  def maturity_profile(1),
    do: %{name: :initial, process: :ad_hoc, depends_on_heroics: true, predictable: false}

  def maturity_profile(2),
    do: %{
      name: :managed,
      process: :basic_project_management,
      repeatable: true,
      predictable: false
    }

  def maturity_profile(3),
    do: %{
      name: :defined,
      process: :documented_standard,
      tailored_per_project: true,
      predictable: true
    }

  def maturity_profile(4),
    do: %{
      name: :quantitatively_managed,
      process: :measured,
      quantitatively_controlled: true,
      predictable: true
    }

  def maturity_profile(5),
    do: %{
      name: :optimizing,
      process: :continuous_improvement,
      feedback_driven: true,
      predictable: true
    }

  def maturity_profile(_level), do: nil

  def methodology_profile(:waterfall),
    do: %{
      sequence: :strict,
      customer_involvement: :low,
      scope_flexibility: :low,
      rework: :one_phase_back,
      late_defect_risk: :high
    }

  def methodology_profile(:spiral),
    do: %{
      sequence: :cyclic,
      customer_involvement: :per_cycle,
      scope_flexibility: :risk_driven,
      rework: :next_cycle,
      late_defect_risk: :managed_by_risk_review
    }

  def methodology_profile(:prototyping),
    do: %{
      sequence: :iterative_feedback,
      customer_involvement: :frequent,
      scope_flexibility: :fluid,
      rework: :continuous_refinement,
      disposable: true
    }

  def methodology_profile(:rapid_application_development),
    do: %{sequence: :phase_bound_prototyping, scope_flexibility: :low, design_risk: :poor_design}

  def methodology_profile(methodology) when methodology in [:agile, :extreme_programming, :scrum],
    do: %{sequence: :iterative, customer_involvement: :frequent, scope_flexibility: :high}

  def methodology_profile(_methodology), do: nil

  def waterfall_transition_allowed?(from, to)
      when from in @phases and to in @phases do
    from_index = Enum.find_index(@phases, &(&1 == from))
    to_index = Enum.find_index(@phases, &(&1 == to))
    to_index == from_index + 1 or to_index == from_index - 1
  end

  def waterfall_transition_allowed?(_from, _to), do: false

  def spiral_risk(impact, likelihood)
      when is_integer(impact) and impact in 1..5 and is_integer(likelihood) and
             likelihood in 1..5 do
    score = impact * likelihood

    priority =
      cond do
        score >= 15 -> :critical
        score >= 8 -> :high
        score >= 4 -> :medium
        true -> :low
      end

    %{score: score, priority: priority, mitigation_required: score >= 4}
  end

  def spiral_risk(_impact, _likelihood), do: nil

  def prototype_decision(%{} = prototype) do
    cond do
      not valid_booleans?(prototype) ->
        {:error, :invalid_request}

      not flag(prototype, :viable_cost) ->
        {:ok, %{decision: :abandon, reasons: [:cost_or_viability_failed]}}

      flag(prototype, :concept_proven) and flag(prototype, :feedback_collected) ->
        {:ok, %{decision: :promote_validated_behavior, reasons: []}}

      flag(prototype, :feedback_collected) ->
        {:ok, %{decision: :refine, reasons: [:concept_not_yet_proven]}}

      true ->
        {:ok, %{decision: :hold, reasons: [:feedback_absent]}}
    end
  end

  def prototype_decision(_prototype), do: {:error, :invalid_request}

  def evaluate(%{kind: :lifecycle_security} = request) do
    if valid_booleans?(request) do
      reasons =
        []
        |> add_unless(flag(request, :security_from_initiation), :security_retrofitted_late)
        |> add_unless(flag(request, :confidentiality_goal), :confidentiality_goal_absent)
        |> add_unless(flag(request, :integrity_goal), :integrity_goal_absent)
        |> add_unless(flag(request, :availability_goal), :availability_goal_absent)
        |> add_unless(
          flag(request, :developer_security_collaboration),
          :developer_security_siloed
        )
        |> add_unless(
          flag(request, :security_tested_before_release),
          :security_untested_at_release
        )

      {:ok, %{decision: decide(reasons, [:security_retrofitted_late]), reasons: reasons}}
    else
      {:error, :invalid_request}
    end
  end

  def evaluate(%{kind: :maturity, level: level}) do
    case maturity_profile(level) do
      nil -> {:error, :invalid_request}
      profile -> {:ok, %{decision: :allow, reasons: [], profile: profile}}
    end
  end

  def evaluate(%{kind: :methodology, methodology: methodology} = request) do
    cond do
      methodology not in @methodologies ->
        {:error, :invalid_request}

      not valid_booleans?(request) ->
        {:error, :invalid_request}

      true ->
        reasons =
          []
          |> add_unless(flag(request, :requirements_verified), :verification_absent)
          |> add_unless(flag(request, :mission_validated), :validation_absent)

        {:ok,
         %{
           decision: decide(reasons, []),
           reasons: reasons,
           profile: methodology_profile(methodology)
         }}
    end
  end

  def evaluate(%{kind: :spiral_cycle, impact: impact, likelihood: likelihood} = request) do
    risk = spiral_risk(impact, likelihood)

    cond do
      is_nil(risk) ->
        {:error, :invalid_request}

      not valid_booleans?(request) ->
        {:error, :invalid_request}

      true ->
        reasons =
          []
          |> add_unless(flag(request, :stakeholders_committed), :anchor_commitment_absent)
          |> add_unless(flag(request, :risks_reviewed_this_cycle), :cycle_risk_review_absent)
          |> add_if(
            risk.mitigation_required and not flag(request, :mitigation_planned),
            :risk_without_mitigation
          )

        {:ok,
         %{decision: decide(reasons, [:risk_without_mitigation]), reasons: reasons, risk: risk}}
    end
  end

  def evaluate(%{kind: :prototype} = request), do: prototype_decision(request)
  def evaluate(_request), do: {:error, :invalid_request}

  defp valid_booleans?(record) do
    Enum.all?(@boolean_fields, fn field ->
      is_boolean(Map.get(record, field, false))
    end)
  end

  defp flag(record, field), do: Map.get(record, field, false) == true

  defp decide(reasons, deny_reasons) do
    cond do
      Enum.any?(reasons, &(&1 in deny_reasons)) -> :deny
      reasons == [] -> :allow
      true -> :hold
    end
  end

  defp add_unless(reasons, true, _reason), do: reasons
  defp add_unless(reasons, false, reason), do: reasons ++ [reason]
  defp add_if(reasons, true, reason), do: reasons ++ [reason]
  defp add_if(reasons, false, _reason), do: reasons
end
