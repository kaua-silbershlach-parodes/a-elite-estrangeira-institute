defmodule AEliteEstrangeira.StaticCache do
  @moduledoc """
  Read-mostly cache on `:persistent_term`.

  The whole cache is one immutable snapshot term,
  `%{cap: cap, entries: %{key => {value, expires_mono_ms | nil}}}`,
  stored under a single `:persistent_term` key. Reads are lock-free
  and copy nothing: `get/2` resolves the term and looks the key up
  in place, which suits data read on every request and written
  rarely (catalogs, language tables, compiled configuration).

  Writes replace the snapshot and trigger a global garbage
  collection scan in the VM, so they are deliberately the expensive
  side. Writers are serialized with `:global.trans/2`; readers
  never block. Do not use this for per-request writes — that is
  `AEliteEstrangeira.EtsRegistry` territory.

  Closed ceilings:

    * at most #{256} entries by default, hard maximum #{1024};
      a new key past the cap returns `{:error, :full}` instead of
      evicting silently, replacing an existing key always succeeds;
    * keys are atoms or binaries of at most 128 bytes;
    * a value's external (serialized) size is at most 1 MiB;
    * TTLs are clamped to `0..86_400_000` ms against monotonic
      time. Expired entries read as misses and are pruned on the
      next write. A TTL of `0` means no retention.
  """

  @term_key {__MODULE__, :snapshot}
  @default_cap 256
  @max_cap 1_024
  @max_key_bytes 128
  @max_value_bytes 1_048_576
  @max_ttl_ms 86_400_000

  @type key :: atom() | binary()

  @doc """
  Stores `value` under `key`. Options: `:ttl_ms` (absent means the
  entry does not expire).
  """
  @spec put(key(), term(), keyword()) ::
          :ok | {:error, :full | :invalid_key | :too_large}
  def put(key, value, opts \\ []) do
    cond do
      not valid_key?(key) -> {:error, :invalid_key}
      term_bytes(value) > @max_value_bytes -> {:error, :too_large}
      true -> write(fn snapshot -> put_entry(snapshot, key, value, expiry(opts)) end)
    end
  end

  @doc "Cached value, or `default` when absent or expired."
  @spec get(key(), term()) :: term()
  def get(key, default \\ nil) do
    case fetch_entry(key) do
      {:ok, value} -> value
      :miss -> default
    end
  end

  @doc "Whether `key` holds an unexpired entry."
  @spec has_key?(key()) :: boolean()
  def has_key?(key), do: match?({:ok, _value}, fetch_entry(key))

  @doc """
  Returns the cached value, computing it with `fun` on a miss and
  storing it best-effort. The computed value is returned even when
  the cache is full. Concurrent misses may each compute; the last
  store wins.
  """
  @spec fetch(key(), keyword(), (() -> term())) :: term()
  def fetch(key, opts \\ [], fun) when is_function(fun, 0) do
    case fetch_entry(key) do
      {:ok, value} ->
        value

      :miss ->
        value = fun.()
        _ = put(key, value, opts)
        value
    end
  end

  @doc "Removes one entry. Returns `:ok` whether it existed or not."
  @spec delete(key()) :: :ok | {:error, :invalid_key}
  def delete(key) do
    if valid_key?(key) do
      write(fn snapshot ->
        {:ok, %{snapshot | entries: Map.delete(prune(snapshot.entries), key)}}
      end)
    else
      {:error, :invalid_key}
    end
  end

  @doc "Sorted list of unexpired keys, at most the cap."
  @spec keys() :: [key()]
  def keys do
    snapshot().entries |> prune() |> Map.keys() |> Enum.sort()
  end

  @doc "Entry count, cap and external size of the snapshot term."
  @spec stats() :: %{
          size: non_neg_integer(),
          cap: pos_integer(),
          size_bytes: non_neg_integer()
        }
  def stats do
    snapshot = snapshot()

    %{
      size: snapshot.entries |> prune() |> map_size(),
      cap: snapshot.cap,
      size_bytes: term_bytes(snapshot)
    }
  end

  @doc """
  Clears every entry and sets the cap (option `:max_entries`,
  clamped to `1..#{1024}`). Administrative; intended for boot and
  tests.
  """
  @spec reset(keyword()) :: :ok
  def reset(opts \\ []) do
    cap = clamp(Keyword.get(opts, :max_entries, @default_cap), 1, @max_cap)

    write(fn _snapshot -> {:ok, %{cap: cap, entries: %{}}} end)
  end

  @doc "Erases the snapshot term entirely; the next read starts empty."
  @spec clear() :: :ok
  def clear do
    write(fn _snapshot -> :erase end)
  end

  ## Internals

  defp fetch_entry(key) do
    if valid_key?(key) do
      case snapshot().entries do
        %{^key => {value, nil}} -> {:ok, value}
        %{^key => {value, expires}} -> if expires > now_ms(), do: {:ok, value}, else: :miss
        _ -> :miss
      end
    else
      :miss
    end
  end

  defp put_entry(snapshot, key, value, expires) do
    entries = prune(snapshot.entries)

    if Map.has_key?(entries, key) or map_size(entries) < snapshot.cap do
      {:ok, %{snapshot | entries: Map.put(entries, key, {value, expires})}}
    else
      {:error, :full}
    end
  end

  # Writers are serialized; the fun returns {:ok, snapshot},
  # {:error, reason} (snapshot untouched) or :erase.
  defp write(fun) do
    :global.trans({__MODULE__, self()}, fn ->
      case fun.(snapshot()) do
        {:ok, snapshot} ->
          :persistent_term.put(@term_key, snapshot)
          :ok

        :erase ->
          :persistent_term.erase(@term_key)
          :ok

        {:error, _reason} = error ->
          error
      end
    end)
  end

  defp snapshot do
    :persistent_term.get(@term_key, %{cap: @default_cap, entries: %{}})
  end

  defp prune(entries) do
    now = now_ms()

    Map.reject(entries, fn
      {_key, {_value, nil}} -> false
      {_key, {_value, expires}} -> expires <= now
    end)
  end

  defp expiry(opts) do
    case Keyword.get(opts, :ttl_ms) do
      nil -> nil
      ttl -> now_ms() + clamp(ttl, 0, @max_ttl_ms)
    end
  end

  # External size counts refc binary contents, which a heap-word
  # count would miss entirely.
  defp term_bytes(term), do: :erlang.external_size(term)

  defp valid_key?(key) when is_atom(key), do: key not in [nil, true, false]
  defp valid_key?(key) when is_binary(key), do: byte_size(key) in 1..@max_key_bytes
  defp valid_key?(_key), do: false

  defp clamp(value, min, max) when is_integer(value), do: value |> max(min) |> min(max)
  defp clamp(_value, min, _max), do: min

  defp now_ms, do: System.monotonic_time(:millisecond)
end
