defmodule AEliteEstrangeira.Illuminati.CareerReadiness do
  @moduledoc """
  Deterministic readiness plan for a timed adaptive assessment.

  The plan carries pacing, item policies, logistics, and priority order
  only. It stores no answers and no personal data.
  """

  @max_items 500
  @max_minutes 1_440
  @early_focus_items 10
  @arrival_minutes_early 60

  @spec plan(map()) :: {:ok, map()} | {:error, :invalid_plan}
  def plan(%{total_items: total, minutes: minutes} = input)
      when is_integer(total) and is_integer(minutes) do
    unscored = Map.get(input, :unscored_items, 0)

    if valid?(total, minutes, unscored) do
      {:ok,
       %{
         total_items: total,
         scored_items: total - unscored,
         unscored_items: unscored,
         minutes: minutes,
         seconds_per_item: Float.round(minutes * 60 / total, 1),
         early_focus_items: min(@early_focus_items, total),
         review: :locked_after_submit,
         blank_policy: :always_answer,
         unscored_policy: :indistinguishable,
         adaptive_expectation: :harder_means_on_track,
         scenario_rule: :relevant_facts_only,
         question_types: [:multiple_choice, :scenario, :drag_and_drop, :hotspot],
         arrival_minutes_early: @arrival_minutes_early,
         checklist: [:validate_venue, :capped_supplies, :contingency_plan],
         priorities: [:safety, :ethics, :business_continuity, :risk_reduction],
         continuing_education: %{
           cycle_years: 3,
           credits_per_cycle: 120,
           credits_per_year: 40
         }
       }}
    else
      {:error, :invalid_plan}
    end
  end

  def plan(_input), do: {:error, :invalid_plan}

  defp valid?(total, minutes, unscored) do
    total >= 1 and total <= @max_items and minutes >= 1 and minutes <= @max_minutes and
      is_integer(unscored) and unscored >= 0 and unscored <= total
  end
end
