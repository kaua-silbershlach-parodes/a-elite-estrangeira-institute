defmodule AEliteEstrangeira.EtsRegistry do
  @moduledoc """
  Bounded ETS registry: counters, dedupe marks and a TTL cache.

  One owner process creates four public tables (counters, dedupe,
  cache, meta) and then stays out of the hot path: callers read and
  write ETS directly, so increments are atomic `:ets.update_counter/4`
  operations and dedupe is decided by `:ets.insert_new/2`, never by a
  read-then-write race.

  Closed ceilings, enforced before insertion:

    * every table has a hard cap on distinct keys, clamped at start
      to a compile-time maximum; a slot is reserved with an atomic
      meta counter before a new key is inserted, so concurrent
      writers cannot push a table past its cap;
    * keys are atoms or binaries of at most 128 bytes;
    * cache values are at most 64 KiB serialized;
    * TTLs are clamped to `0..86_400_000` ms. A TTL of `0` means no
      retention: the entry is already expired on the next read.

  All expiry math uses monotonic time
  (`System.monotonic_time(:millisecond)`), so wall-clock jumps never
  extend or shorten an entry's life. Expired entries are reclaimed
  lazily on access, by `sweep/1`, and by a periodic sweep in the
  owner process.

  Every function takes the registry name first; the default instance
  is named after this module. Start extra instances under distinct
  names for isolation (tests, per-product registries).
  """

  use GenServer

  @max_counters_cap 100_000
  @max_dedupe_cap 500_000
  @max_cache_cap 100_000
  @default_max_counters 10_000
  @default_max_dedupe 50_000
  @default_max_cache 10_000
  @default_dedupe_ttl_ms 300_000
  @default_cache_ttl_ms 60_000
  @default_sweep_interval_ms 60_000
  @max_ttl_ms 86_400_000
  @max_key_bytes 128
  @max_value_bytes 65_536
  @max_delta 1_000_000
  @claim_retries 3

  @type name :: atom()
  @type key :: atom() | binary()

  ## Lifecycle

  def child_spec(opts) do
    %{id: Keyword.get(opts, :name, __MODULE__), start: {__MODULE__, :start_link, [opts]}}
  end

  @doc """
  Starts a registry. Options: `:name`, `:max_counters`, `:max_dedupe`,
  `:max_cache`, `:dedupe_ttl_ms`, `:cache_ttl_ms` and
  `:sweep_interval_ms` (`0` disables the periodic sweep). Caps and
  TTLs are clamped to their closed ceilings.
  """
  def start_link(opts \\ []) do
    name = Keyword.get(opts, :name, __MODULE__)
    GenServer.start_link(__MODULE__, opts, name: name)
  end

  @impl true
  def init(opts) do
    name = Keyword.get(opts, :name, __MODULE__)

    config = %{
      max_counters:
        clamp(Keyword.get(opts, :max_counters, @default_max_counters), 1, @max_counters_cap),
      max_dedupe: clamp(Keyword.get(opts, :max_dedupe, @default_max_dedupe), 1, @max_dedupe_cap),
      max_cache: clamp(Keyword.get(opts, :max_cache, @default_max_cache), 1, @max_cache_cap),
      dedupe_ttl_ms:
        clamp(Keyword.get(opts, :dedupe_ttl_ms, @default_dedupe_ttl_ms), 0, @max_ttl_ms),
      cache_ttl_ms:
        clamp(Keyword.get(opts, :cache_ttl_ms, @default_cache_ttl_ms), 0, @max_ttl_ms),
      sweep_interval_ms:
        clamp(Keyword.get(opts, :sweep_interval_ms, @default_sweep_interval_ms), 0, @max_ttl_ms)
    }

    for kind <- [:counters, :dedupe, :cache, :meta] do
      :ets.new(table(name, kind), [
        :named_table,
        :public,
        :set,
        read_concurrency: true,
        write_concurrency: true
      ])
    end

    for kind <- [:counters, :dedupe, :cache] do
      :ets.insert(table(name, :meta), {kind, 0})
    end

    :persistent_term.put({__MODULE__, name}, config)
    schedule_sweep(config.sweep_interval_ms)
    {:ok, %{name: name, config: config}}
  end

  @impl true
  def handle_call(:sweep, _from, state) do
    {:reply, do_sweep(state.name), state}
  end

  def handle_call(:reset, _from, state) do
    for kind <- [:counters, :dedupe, :cache] do
      :ets.delete_all_objects(table(state.name, kind))
      :ets.insert(table(state.name, :meta), {kind, 0})
    end

    {:reply, :ok, state}
  end

  @impl true
  def handle_info(:sweep, state) do
    do_sweep(state.name)
    schedule_sweep(state.config.sweep_interval_ms)
    {:noreply, state}
  end

  @impl true
  def terminate(_reason, state) do
    :persistent_term.erase({__MODULE__, state.name})
    :ok
  end

  ## Counters

  @doc """
  Atomically adds `delta` (default `1`) to a counter and returns the
  new value. A new key past the counter cap returns
  `{:error, :full}`; existing counters always accept increments.
  """
  @spec incr(name(), key(), integer()) ::
          {:ok, integer()} | {:error, :full | :invalid_key | :invalid_delta | :not_started}
  def incr(name, key, delta \\ 1)

  def incr(name, key, delta) when is_atom(name) and is_integer(delta) do
    cond do
      not valid_key?(key) -> {:error, :invalid_key}
      delta == 0 or abs(delta) > @max_delta -> {:error, :invalid_delta}
      true -> with_tables(name, fn config -> do_incr(name, config, key, delta) end)
    end
  end

  def incr(_name, _key, _delta), do: {:error, :invalid_delta}

  defp do_incr(name, config, key, delta) do
    counters = table(name, :counters)
    now = now_ms()

    case :ets.lookup(counters, key) do
      [{^key, _count, _updated}] ->
        {:ok, :ets.update_counter(counters, key, {2, delta})}

      [] ->
        if reserve(name, :counters, config.max_counters) do
          if :ets.insert_new(counters, {key, delta, now}) do
            {:ok, delta}
          else
            release(name, :counters, 1)
            {:ok, :ets.update_counter(counters, key, {2, delta})}
          end
        else
          {:error, :full}
        end
    end
  end

  @doc "Current counter value, `0` when absent or not started."
  @spec count(name(), key()) :: integer()
  def count(name, key) when is_atom(name) do
    if valid_key?(key) do
      case safe_lookup(table(name, :counters), key) do
        [{^key, count, _updated}] -> count
        _ -> 0
      end
    else
      0
    end
  end

  @doc "Removes a counter, freeing its slot. Returns `:ok` either way."
  @spec remove_counter(name(), key()) :: :ok | {:error, :invalid_key | :not_started}
  def remove_counter(name, key), do: delete_entry(name, :counters, key)

  ## Dedupe

  @doc """
  Atomically marks `key` as seen for `ttl_ms` (registry default when
  omitted). Returns `:new` for the first caller inside the TTL
  window and `:duplicate` for everyone else. An expired mark is
  claimed in place with `:ets.select_replace/2`, so exactly one
  caller wins the new window.
  """
  @spec mark_seen(name(), key(), non_neg_integer() | nil) ::
          :new | :duplicate | {:error, :full | :invalid_key | :not_started}
  def mark_seen(name, key, ttl_ms \\ nil) when is_atom(name) do
    if valid_key?(key) do
      with_tables(name, fn config ->
        ttl = clamp(ttl_ms || config.dedupe_ttl_ms, 0, @max_ttl_ms)
        do_mark_seen(name, config, key, now_ms() + ttl, @claim_retries)
      end)
    else
      {:error, :invalid_key}
    end
  end

  defp do_mark_seen(_name, _config, _key, _expiry, 0), do: :duplicate

  defp do_mark_seen(name, config, key, expiry, retries) do
    dedupe = table(name, :dedupe)
    now = now_ms()

    case :ets.lookup(dedupe, key) do
      [{^key, expires}] when expires > now ->
        :duplicate

      [{^key, _expired}] ->
        claim = [{{key, :"$1"}, [{:"=<", :"$1", now}], [{{key, expiry}}]}]

        if :ets.select_replace(dedupe, claim) == 1 do
          :new
        else
          do_mark_seen(name, config, key, expiry, retries - 1)
        end

      [] ->
        cond do
          not reserve(name, :dedupe, config.max_dedupe) ->
            # Expired marks may be holding the slots; reclaim and retry once.
            do_sweep_kind(name, :dedupe)

            if reserve(name, :dedupe, config.max_dedupe) do
              insert_mark(name, config, key, expiry, retries)
            else
              {:error, :full}
            end

          true ->
            insert_mark(name, config, key, expiry, retries)
        end
    end
  end

  defp insert_mark(name, config, key, expiry, retries) do
    if :ets.insert_new(table(name, :dedupe), {key, expiry}) do
      :new
    else
      release(name, :dedupe, 1)
      do_mark_seen(name, config, key, expiry, retries - 1)
    end
  end

  @doc "Whether `key` carries an unexpired dedupe mark."
  @spec seen?(name(), key()) :: boolean()
  def seen?(name, key) when is_atom(name) do
    if valid_key?(key) do
      case safe_lookup(table(name, :dedupe), key) do
        [{^key, expires}] -> expires > now_ms()
        _ -> false
      end
    else
      false
    end
  end

  @doc "Drops a dedupe mark, freeing its slot."
  @spec forget(name(), key()) :: :ok | {:error, :invalid_key | :not_started}
  def forget(name, key), do: delete_entry(name, :dedupe, key)

  ## Cache

  @doc """
  Stores `value` under `key` for `ttl_ms` (registry default when
  omitted). Replacing an existing key always succeeds; a new key
  past the cache cap returns `{:error, :full}` and a value over
  64 KiB serialized returns `{:error, :too_large}`.
  """
  @spec put(name(), key(), term(), non_neg_integer() | nil) ::
          :ok | {:error, :full | :invalid_key | :too_large | :not_started}
  def put(name, key, value, ttl_ms \\ nil) when is_atom(name) do
    cond do
      not valid_key?(key) ->
        {:error, :invalid_key}

      byte_size(:erlang.term_to_binary(value)) > @max_value_bytes ->
        {:error, :too_large}

      true ->
        with_tables(name, fn config ->
          ttl = clamp(ttl_ms || config.cache_ttl_ms, 0, @max_ttl_ms)
          do_put(name, config, key, value, now_ms() + ttl)
        end)
    end
  end

  defp do_put(name, config, key, value, expiry) do
    cache = table(name, :cache)

    case :ets.lookup(cache, key) do
      [{^key, _old, _expires}] ->
        :ets.insert(cache, {key, value, expiry})
        :ok

      [] ->
        if reserve(name, :cache, config.max_cache) do
          if :ets.insert_new(cache, {key, value, expiry}) do
            :ok
          else
            release(name, :cache, 1)
            :ets.insert(cache, {key, value, expiry})
            :ok
          end
        else
          do_sweep_kind(name, :cache)

          if reserve(name, :cache, config.max_cache) do
            :ets.insert(cache, {key, value, expiry})
            :ok
          else
            {:error, :full}
          end
        end
    end
  end

  @doc "Cached value, or `:miss` when absent, expired or not started."
  @spec get(name(), key()) :: {:ok, term()} | :miss
  def get(name, key) when is_atom(name) do
    if valid_key?(key) do
      case safe_lookup(table(name, :cache), key) do
        [{^key, value, expires}] ->
          if expires > now_ms() do
            {:ok, value}
          else
            expire_entry(name, key, expires)
            :miss
          end

        _ ->
          :miss
      end
    else
      :miss
    end
  end

  @doc """
  Returns the cached value, computing and storing it with `fun` on a
  miss. Concurrent misses may each compute; the last store wins.
  A full cache still returns the computed value, unstored.
  """
  @spec fetch(name(), key(), non_neg_integer() | nil, (() -> term())) :: {:ok, term()}
  def fetch(name, key, ttl_ms \\ nil, fun) when is_atom(name) and is_function(fun, 0) do
    case get(name, key) do
      {:ok, value} ->
        {:ok, value}

      :miss ->
        value = fun.()
        _ = put(name, key, value, ttl_ms)
        {:ok, value}
    end
  end

  @doc "Removes a cache entry, freeing its slot."
  @spec delete(name(), key()) :: :ok | {:error, :invalid_key | :not_started}
  def delete(name, key), do: delete_entry(name, :cache, key)

  ## Administration

  @doc "Deletes every expired dedupe mark and cache entry now."
  @spec sweep(name()) :: %{dedupe: non_neg_integer(), cache: non_neg_integer()}
  def sweep(name) when is_atom(name) do
    if Process.whereis(name), do: GenServer.call(name, :sweep), else: %{dedupe: 0, cache: 0}
  end

  @doc """
  Clears all three tables. Administrative: quiesce writers first, as
  in-flight reservations are reset with the tables.
  """
  @spec reset(name()) :: :ok | {:error, :not_started}
  def reset(name) when is_atom(name) do
    if Process.whereis(name), do: GenServer.call(name, :reset), else: {:error, :not_started}
  end

  @doc "Sizes, caps and ETS memory per table."
  @spec stats(name()) :: map()
  def stats(name) when is_atom(name) do
    case config(name) do
      nil ->
        %{started: false}

      config ->
        wordsize = :erlang.system_info(:wordsize)

        tables =
          for kind <- [:counters, :dedupe, :cache], into: %{} do
            table = table(name, kind)

            {kind,
             %{
               size: :ets.info(table, :size),
               cap: Map.fetch!(config, :"max_#{kind}"),
               memory_bytes: :ets.info(table, :memory) * wordsize
             }}
          end

        %{started: true, tables: tables}
    end
  end

  ## Internals

  defp do_sweep(name) do
    %{dedupe: do_sweep_kind(name, :dedupe), cache: do_sweep_kind(name, :cache)}
  end

  defp do_sweep_kind(name, kind) do
    now = now_ms()

    pattern =
      case kind do
        :dedupe -> [{{:_, :"$1"}, [{:"=<", :"$1", now}], [true]}]
        :cache -> [{{:_, :_, :"$1"}, [{:"=<", :"$1", now}], [true]}]
      end

    removed = :ets.select_delete(table(name, kind), pattern)
    release(name, kind, removed)
    removed
  end

  defp expire_entry(name, key, expires) do
    pattern = [{{key, :_, expires}, [], [true]}]
    removed = :ets.select_delete(table(name, :cache), pattern)
    release(name, :cache, removed)
    :ok
  rescue
    ArgumentError -> :ok
  end

  defp delete_entry(name, kind, key) when is_atom(name) do
    if valid_key?(key) do
      with_tables(name, fn _config ->
        pattern =
          case kind do
            :counters -> [{{key, :_, :_}, [], [true]}]
            :dedupe -> [{{key, :_}, [], [true]}]
            :cache -> [{{key, :_, :_}, [], [true]}]
          end

        removed = :ets.select_delete(table(name, kind), pattern)
        release(name, kind, removed)
        :ok
      end)
    else
      {:error, :invalid_key}
    end
  end

  # Slot reservation: the meta counter is the closed ceiling. It is
  # incremented atomically before a new key lands and released on
  # every removal path, so table size can never exceed the cap.
  defp reserve(name, kind, cap) do
    meta = table(name, :meta)
    reserved = :ets.update_counter(meta, kind, {2, 1}, {kind, 0})

    if reserved <= cap do
      true
    else
      release(name, kind, 1)
      false
    end
  end

  defp release(_name, _kind, 0), do: :ok

  defp release(name, kind, n) when n > 0 do
    # Threshold form floors the counter at zero.
    :ets.update_counter(table(name, :meta), kind, {2, -n, 0, 0}, {kind, 0})
    :ok
  rescue
    ArgumentError -> :ok
  end

  defp with_tables(name, fun) do
    case config(name) do
      nil -> {:error, :not_started}
      config -> fun.(config)
    end
  rescue
    ArgumentError -> {:error, :not_started}
  end

  defp config(name), do: :persistent_term.get({__MODULE__, name}, nil)

  defp safe_lookup(table, key) do
    :ets.lookup(table, key)
  rescue
    ArgumentError -> []
  end

  defp table(name, kind), do: :"#{name}.#{kind}"

  defp schedule_sweep(0), do: :ok
  defp schedule_sweep(ms), do: Process.send_after(self(), :sweep, ms)

  defp valid_key?(key) when is_atom(key), do: key not in [nil, true, false]
  defp valid_key?(key) when is_binary(key), do: byte_size(key) in 1..@max_key_bytes
  defp valid_key?(_key), do: false

  defp clamp(value, min, max) when is_integer(value), do: value |> max(min) |> min(max)
  defp clamp(_value, min, _max), do: min

  defp now_ms, do: System.monotonic_time(:millisecond)
end
