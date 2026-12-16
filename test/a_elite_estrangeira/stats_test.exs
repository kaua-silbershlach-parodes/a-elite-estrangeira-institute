defmodule AEliteEstrangeira.StatsTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Stats

  test "welford mean and variance match batch calculation" do
    stats = Enum.reduce([2, 4, 4, 4, 5, 5, 7, 9], Stats.new(), &Stats.push(&2, &1))
    assert stats.count == 8
    assert_in_delta stats.mean, 5.0, 0.001
    assert_in_delta Stats.variance(stats), 4.571, 0.001
  end

  test "ring buffer keeps only the recent window" do
    stats = Enum.reduce(1..10, Stats.new(3), &Stats.push(&2, &1))
    assert Stats.recent(stats) == [8, 9, 10]
    assert stats.window_size == 3
    assert stats.count == 10
  end
end
