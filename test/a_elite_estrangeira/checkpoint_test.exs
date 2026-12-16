defmodule AEliteEstrangeira.CheckpointTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Checkpoint

  defp start_checkpoint(opts \\ []) do
    name = :"#{__MODULE__}.#{System.unique_integer([:positive])}"
    start_supervised!({Checkpoint, Keyword.put(opts, :name, name)})
    name
  end

  test "recorded samples feed the Welford summary" do
    name = start_checkpoint()

    for value <- [2, 4, 4, 4, 5, 5, 7, 9] do
      assert {:ok, _seq} = Checkpoint.record(name, value)
    end

    summary = Checkpoint.summary(name)
    assert summary.count == 8
    assert_in_delta summary.mean, 5.0, 0.001
    assert summary.seq == 8
    assert summary.ring_size == 8
    assert summary.cap == 512
    assert summary.uptime_ms >= 0
  end

  test "the ring keeps only the most recent cap entries" do
    name = start_checkpoint(cap: 3)

    for value <- 1..5, do: {:ok, _seq} = Checkpoint.record(name, value)

    entries = Checkpoint.recent(name)
    assert Enum.map(entries, & &1.value) == [3, 4, 5]
    assert Enum.map(entries, & &1.seq) == [3, 4, 5]
    assert Checkpoint.summary(name).ring_size == 3
    # Statistics still cover the whole run, not just the ring.
    assert Checkpoint.summary(name).count == 5
  end

  test "recent honours a limit, oldest first" do
    name = start_checkpoint()
    for value <- 1..5, do: {:ok, _seq} = Checkpoint.record(name, value)

    assert Enum.map(Checkpoint.recent(name, 2), & &1.value) == [4, 5]
  end

  test "marks report monotonic intervals and feed the statistics" do
    name = start_checkpoint()

    assert {:ok, 1, nil} = Checkpoint.mark(name, :boot)
    assert {:ok, 2, interval} = Checkpoint.mark(name, "loaded")
    assert is_integer(interval) and interval >= 0

    entries = Checkpoint.recent(name)

    assert [%{kind: :mark, label: :boot, interval_ms: nil}, %{kind: :mark, label: "loaded"}] =
             entries

    summary = Checkpoint.summary(name)
    assert summary.count == 1
    assert is_integer(summary.last_mark_mono_ms)
  end

  test "snapshot and restore replay the ring into another instance" do
    source = start_checkpoint(cap: 10)
    {:ok, _seq, nil} = Checkpoint.mark(source, :start)
    {:ok, _seq} = Checkpoint.record(source, 10)
    {:ok, _seq} = Checkpoint.record(source, 20)

    snapshot = Checkpoint.snapshot(source)
    assert snapshot.version == 1
    assert snapshot.seq == 3
    assert snapshot.summary.count == 2
    assert length(snapshot.entries) == 3

    target = start_checkpoint(cap: 10)
    assert :ok = Checkpoint.restore(target, snapshot)

    assert Enum.map(Checkpoint.recent(target), & &1.seq) == [1, 2, 3]
    summary = Checkpoint.summary(target)
    assert summary.seq == 3
    assert summary.count == 2
    assert_in_delta summary.mean, snapshot.summary.mean, 0.001

    # Sequence continues after the restored entries.
    assert {:ok, 4} = Checkpoint.record(target, 30)
  end

  test "restore into a smaller cap keeps only the newest entries" do
    source = start_checkpoint(cap: 10)
    for value <- 1..5, do: {:ok, _seq} = Checkpoint.record(source, value)

    target = start_checkpoint(cap: 2)
    assert :ok = Checkpoint.restore(target, Checkpoint.snapshot(source))
    assert Enum.map(Checkpoint.recent(target), & &1.value) == [4, 5]
  end

  test "invalid values, labels and snapshots are rejected" do
    name = start_checkpoint()

    assert {:error, :invalid_value} = Checkpoint.record(name, "10")
    assert {:error, :invalid_value} = Checkpoint.record(name, 1.0e16)
    assert {:error, :invalid_label} = Checkpoint.mark(name, "")
    assert {:error, :invalid_label} = Checkpoint.mark(name, String.duplicate("l", 129))
    assert {:error, :invalid_snapshot} = Checkpoint.restore(name, %{version: 99, entries: []})
    assert {:error, :invalid_snapshot} = Checkpoint.restore(name, %{version: 1, entries: [%{}]})
    assert {:error, :invalid_snapshot} = Checkpoint.restore(name, :nope)
  end

  test "cap is clamped to the closed ceiling" do
    name = start_checkpoint(cap: 1_000_000)
    assert Checkpoint.summary(name).cap == 10_000
  end

  test "reset clears ring, statistics and sequence" do
    name = start_checkpoint()
    {:ok, 1} = Checkpoint.record(name, 5)
    {:ok, 2, nil} = Checkpoint.mark(name, :done)

    assert :ok = Checkpoint.reset(name)
    assert Checkpoint.recent(name) == []

    summary = Checkpoint.summary(name)
    assert summary.count == 0
    assert summary.seq == 0
    assert summary.last_mark_mono_ms == nil
    assert {:ok, 1} = Checkpoint.record(name, 7)
  end

  test "a checkpoint that was never started answers without raising" do
    name = :"#{__MODULE__}.never_started"

    assert {:error, :not_started} = Checkpoint.record(name, 1)
    assert {:error, :not_started} = Checkpoint.mark(name, :boot)
    assert {:error, :not_started} = Checkpoint.summary(name)
    assert Checkpoint.recent(name) == []
  end
end
