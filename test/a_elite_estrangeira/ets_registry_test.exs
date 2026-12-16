defmodule AEliteEstrangeira.EtsRegistryTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.EtsRegistry

  defp start_registry(opts \\ []) do
    name = :"#{__MODULE__}.#{System.unique_integer([:positive])}"
    start_supervised!({EtsRegistry, Keyword.put(opts, :name, name)})
    name
  end

  describe "counters" do
    test "increments atomically and reads back" do
      name = start_registry()

      assert {:ok, 1} = EtsRegistry.incr(name, :hits)
      assert {:ok, 3} = EtsRegistry.incr(name, :hits, 2)
      assert {:ok, 2} = EtsRegistry.incr(name, :hits, -1)
      assert EtsRegistry.count(name, :hits) == 2
      assert EtsRegistry.count(name, :absent) == 0
    end

    test "concurrent increments lose nothing" do
      name = start_registry()

      1..50
      |> Task.async_stream(fn _ -> EtsRegistry.incr(name, :hits) end)
      |> Stream.run()

      assert EtsRegistry.count(name, :hits) == 50
    end

    test "new keys past the cap are refused, existing keys still count" do
      name = start_registry(max_counters: 2)

      assert {:ok, 1} = EtsRegistry.incr(name, :a)
      assert {:ok, 1} = EtsRegistry.incr(name, :b)
      assert {:error, :full} = EtsRegistry.incr(name, :c)
      assert {:ok, 2} = EtsRegistry.incr(name, :a)

      assert :ok = EtsRegistry.remove_counter(name, :b)
      assert {:ok, 1} = EtsRegistry.incr(name, :c)
    end

    test "invalid keys and deltas are rejected" do
      name = start_registry()

      assert {:error, :invalid_key} = EtsRegistry.incr(name, "")
      assert {:error, :invalid_key} = EtsRegistry.incr(name, String.duplicate("k", 129))
      assert {:error, :invalid_delta} = EtsRegistry.incr(name, :a, 0)
      assert {:error, :invalid_delta} = EtsRegistry.incr(name, :a, 1_000_001)
    end
  end

  describe "dedupe" do
    test "first mark is new, repeats inside the TTL are duplicates" do
      name = start_registry()

      assert :new = EtsRegistry.mark_seen(name, "event-1")
      assert :duplicate = EtsRegistry.mark_seen(name, "event-1")
      assert EtsRegistry.seen?(name, "event-1")
      refute EtsRegistry.seen?(name, "event-2")
    end

    test "exactly one concurrent caller wins the mark" do
      name = start_registry()

      results =
        1..50
        |> Task.async_stream(fn _ -> EtsRegistry.mark_seen(name, "event-1") end)
        |> Enum.map(fn {:ok, result} -> result end)

      assert Enum.count(results, &(&1 == :new)) == 1
      assert Enum.count(results, &(&1 == :duplicate)) == 49
    end

    test "an expired mark can be claimed again" do
      name = start_registry()

      assert :new = EtsRegistry.mark_seen(name, "event-1", 0)
      refute EtsRegistry.seen?(name, "event-1")
      assert :new = EtsRegistry.mark_seen(name, "event-1")
      assert :duplicate = EtsRegistry.mark_seen(name, "event-1")
    end

    test "cap refuses new marks until expired slots are reclaimed" do
      name = start_registry(max_dedupe: 1)

      assert :new = EtsRegistry.mark_seen(name, "a", 0)
      # The expired mark still holds the only slot; marking a new key
      # sweeps it and succeeds.
      assert :new = EtsRegistry.mark_seen(name, "b")
      assert {:error, :full} = EtsRegistry.mark_seen(name, "c")
      assert :duplicate = EtsRegistry.mark_seen(name, "b")

      assert :ok = EtsRegistry.forget(name, "b")
      assert :new = EtsRegistry.mark_seen(name, "c")
    end
  end

  describe "cache" do
    test "put, get, delete and miss" do
      name = start_registry()

      assert :miss = EtsRegistry.get(name, :config)
      assert :ok = EtsRegistry.put(name, :config, %{mode: :on})
      assert {:ok, %{mode: :on}} = EtsRegistry.get(name, :config)
      assert :ok = EtsRegistry.delete(name, :config)
      assert :miss = EtsRegistry.get(name, :config)
    end

    test "expired entries miss and are swept" do
      name = start_registry()

      assert :ok = EtsRegistry.put(name, :short, 1, 0)
      assert :miss = EtsRegistry.get(name, :short)

      assert :ok = EtsRegistry.put(name, :swept, 2, 0)
      assert %{cache: 1, dedupe: 0} = EtsRegistry.sweep(name)
      assert EtsRegistry.stats(name).tables.cache.size == 0
    end

    test "cap refuses new keys, replacement always succeeds" do
      name = start_registry(max_cache: 1)

      assert :ok = EtsRegistry.put(name, :a, 1)
      assert {:error, :full} = EtsRegistry.put(name, :b, 2)
      assert :ok = EtsRegistry.put(name, :a, 3)
      assert {:ok, 3} = EtsRegistry.get(name, :a)
    end

    test "oversized values are rejected" do
      name = start_registry()
      assert {:error, :too_large} = EtsRegistry.put(name, :big, String.duplicate("x", 65_537))
    end

    test "fetch computes once and then serves from cache" do
      name = start_registry()
      {:ok, agent} = Agent.start_link(fn -> 0 end)
      compute = fn -> Agent.get_and_update(agent, fn n -> {n + 1, n + 1} end) end

      assert {:ok, 1} = EtsRegistry.fetch(name, :answer, compute)
      assert {:ok, 1} = EtsRegistry.fetch(name, :answer, compute)
      assert Agent.get(agent, & &1) == 1
    end
  end

  test "stats report sizes against caps and reset clears everything" do
    name = start_registry(max_counters: 5)

    {:ok, 1} = EtsRegistry.incr(name, :a)
    :new = EtsRegistry.mark_seen(name, "e")
    :ok = EtsRegistry.put(name, :k, :v)

    stats = EtsRegistry.stats(name)
    assert stats.started

    assert stats.tables.counters == %{
             size: 1,
             cap: 5,
             memory_bytes: stats.tables.counters.memory_bytes
           }

    assert stats.tables.dedupe.size == 1
    assert stats.tables.cache.size == 1

    assert :ok = EtsRegistry.reset(name)
    assert EtsRegistry.count(name, :a) == 0
    refute EtsRegistry.seen?(name, "e")
    assert :miss = EtsRegistry.get(name, :k)
    assert {:ok, 1} = EtsRegistry.incr(name, :a)
  end

  test "a registry that was never started answers without raising" do
    name = :"#{__MODULE__}.never_started"

    assert {:error, :not_started} = EtsRegistry.incr(name, :a)
    assert {:error, :not_started} = EtsRegistry.mark_seen(name, "e")
    assert {:error, :not_started} = EtsRegistry.put(name, :k, :v)
    assert EtsRegistry.count(name, :a) == 0
    refute EtsRegistry.seen?(name, "e")
    assert :miss = EtsRegistry.get(name, :k)
    assert %{started: false} = EtsRegistry.stats(name)
  end
end
