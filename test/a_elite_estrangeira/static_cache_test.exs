defmodule AEliteEstrangeira.StaticCacheTest do
  # persistent_term is global, so these tests cannot run concurrently
  # with anything else touching the cache.
  use ExUnit.Case, async: false

  alias AEliteEstrangeira.StaticCache

  setup do
    :ok = StaticCache.reset()
    on_exit(fn -> StaticCache.clear() end)
    :ok
  end

  test "put, get with default, has_key? and delete" do
    assert StaticCache.get(:catalog) == nil
    assert StaticCache.get(:catalog, :fallback) == :fallback
    refute StaticCache.has_key?(:catalog)

    assert :ok = StaticCache.put(:catalog, %{entries: 486})
    assert StaticCache.get(:catalog) == %{entries: 486}
    assert StaticCache.has_key?(:catalog)

    assert :ok = StaticCache.delete(:catalog)
    assert StaticCache.get(:catalog) == nil
    assert :ok = StaticCache.delete(:catalog)
  end

  test "expired entries read as misses and leave the key list" do
    assert :ok = StaticCache.put(:short, 1, ttl_ms: 0)
    assert :ok = StaticCache.put(:kept, 2)

    assert StaticCache.get(:short) == nil
    refute StaticCache.has_key?(:short)
    assert StaticCache.keys() == [:kept]
    assert StaticCache.stats().size == 1
  end

  test "cap refuses new keys, replacement always succeeds" do
    :ok = StaticCache.reset(max_entries: 2)

    assert :ok = StaticCache.put(:a, 1)
    assert :ok = StaticCache.put(:b, 2)
    assert {:error, :full} = StaticCache.put(:c, 3)
    assert :ok = StaticCache.put(:a, 10)
    assert StaticCache.get(:a) == 10
    assert StaticCache.stats() == %{size: 2, cap: 2, size_bytes: StaticCache.stats().size_bytes}
  end

  test "cap is clamped to the closed ceiling" do
    :ok = StaticCache.reset(max_entries: 1_000_000)
    assert StaticCache.stats().cap == 1_024

    :ok = StaticCache.reset(max_entries: 0)
    assert StaticCache.stats().cap == 1
  end

  test "invalid keys and oversized values are rejected" do
    assert {:error, :invalid_key} = StaticCache.put("", 1)
    assert {:error, :invalid_key} = StaticCache.put(String.duplicate("k", 129), 1)
    assert {:error, :too_large} = StaticCache.put(:big, String.duplicate("x", 1_048_577))
    assert StaticCache.get("") == nil
  end

  test "fetch computes once and then serves from cache" do
    {:ok, agent} = Agent.start_link(fn -> 0 end)
    compute = fn -> Agent.get_and_update(agent, fn n -> {n + 1, n + 1} end) end

    assert StaticCache.fetch(:answer, compute) == 1
    assert StaticCache.fetch(:answer, compute) == 1
    assert Agent.get(agent, & &1) == 1
  end

  test "fetch still returns the value when the cache is full" do
    :ok = StaticCache.reset(max_entries: 1)
    :ok = StaticCache.put(:taken, true)

    assert StaticCache.fetch(:other, fn -> :computed end) == :computed
    assert StaticCache.get(:other) == nil
  end

  test "clear erases the snapshot and the next put starts empty" do
    :ok = StaticCache.put(:a, 1)
    assert :ok = StaticCache.clear()
    assert StaticCache.get(:a) == nil
    assert StaticCache.stats().size == 0

    assert :ok = StaticCache.put(:b, 2)
    assert StaticCache.keys() == [:b]
  end
end
