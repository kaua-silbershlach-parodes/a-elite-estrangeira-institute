defmodule AEliteEstrangeira.Illuminati.CareerReadinessTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.CareerReadiness

  test "builds pacing and policies for an adaptive assessment" do
    assert {:ok, plan} =
             CareerReadiness.plan(%{total_items: 150, minutes: 180, unscored_items: 25})

    assert plan.scored_items == 125
    assert plan.seconds_per_item == 72.0
    assert plan.early_focus_items == 10
    assert plan.review == :locked_after_submit
    assert plan.blank_policy == :always_answer
    assert plan.unscored_policy == :indistinguishable
    assert plan.arrival_minutes_early == 60
    assert plan.priorities == [:safety, :ethics, :business_continuity, :risk_reduction]
    assert plan.continuing_education.credits_per_cycle == 120
  end

  test "caps early focus at the item count" do
    assert {:ok, plan} = CareerReadiness.plan(%{total_items: 4, minutes: 10})
    assert plan.early_focus_items == 4
    assert plan.unscored_items == 0
  end

  test "rejects invalid plans" do
    assert {:error, :invalid_plan} = CareerReadiness.plan(%{total_items: 0, minutes: 180})
    assert {:error, :invalid_plan} = CareerReadiness.plan(%{total_items: 100, minutes: 0})

    assert {:error, :invalid_plan} =
             CareerReadiness.plan(%{total_items: 100, minutes: 180, unscored_items: 101})

    assert {:error, :invalid_plan} = CareerReadiness.plan(%{})
  end
end
