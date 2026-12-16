defmodule AEliteEstrangeira.Checkpoint do
  @moduledoc """
  Progress checkpoint with a bounded ETS ring and Welford statistics.

  Two kinds of entries share one ring:

    * `record/2` stores a numeric sample;
    * `mark/2` stores a labelled progress point and, from the
      second mark on, the monotonic interval since the previous
      mark.

  Samples and mark intervals feed an `AEliteEstrangeira.Stats`
  accumulator (Welford mean/variance in O(1) memory, through its
  `new/1`, `push/2` and `summary/1` only), so statistics cover the
  whole run while the ring keeps just the recent window.

  The ring is a public ETS table of `cap` slots; entry `seq` lands
  in slot `rem(seq, cap)` and overwrites the oldest entry, so memory
  is closed at start: `cap` is clamped to `1..10_000` (default 512).
  Writes are serialized by the owner process, which also holds the
  `Stats` struct; `recent/2` reads ETS directly from the caller.

  All timestamps are monotonic milliseconds. `snapshot/1` exports
  the ring plus the statistics summary as plain data and
  `restore/2` replays it into an instance, rebuilding the Welford
  accumulator from the ring entries. Statistics therefore cover the
  restored window, not the pre-snapshot run: the summary in the
  snapshot is the record of the full run.

  Every function takes the checkpoint name first; the default
  instance is named after this module.
  """

  use GenServer

  alias AEliteEstrangeira.Stats

  @default_cap 512
  @max_cap 10_000
  @max_label_bytes 128
  @max_abs_value 1.0e15
  @snapshot_version 1

  @type name :: atom()
  @type entry :: %{
          required(:seq) => pos_integer(),
          required(:at_mono_ms) => integer(),
          required(:kind) => :value | :mark,
          optional(:value) => number(),
          optional(:label) => atom() | binary(),
          optional(:interval_ms) => non_neg_integer() | nil
        }

  ## Lifecycle

  def child_spec(opts) do
    %{id: Keyword.get(opts, :name, __MODULE__), start: {__MODULE__, :start_link, [opts]}}
  end

  @doc "Starts a checkpoint. Options: `:name`, `:cap` (clamped to `1..10_000`)."
  def start_link(opts \\ []) do
    name = Keyword.get(opts, :name, __MODULE__)
    GenServer.start_link(__MODULE__, opts, name: name)
  end

  @impl true
  def init(opts) do
    name = Keyword.get(opts, :name, __MODULE__)
    cap = clamp(Keyword.get(opts, :cap, @default_cap), 1, @max_cap)

    table = :ets.new(table(name), [:named_table, :public, :set, read_concurrency: true])

    {:ok,
     %{
       name: name,
       table: table,
       cap: cap,
       stats: Stats.new(cap),
       seq: 0,
       last_mark_mono_ms: nil,
       started_mono_ms: now_ms()
     }}
  end

  ## Writes

  @doc """
  Records a numeric sample. Returns `{:ok, seq}` with the entry's
  sequence number, starting at 1.
  """
  @spec record(name(), number()) ::
          {:ok, pos_integer()} | {:error, :invalid_value | :not_started}
  def record(name, value) when is_atom(name) and is_number(value) do
    if abs(value) <= @max_abs_value do
      call(name, {:record, value})
    else
      {:error, :invalid_value}
    end
  end

  def record(_name, _value), do: {:error, :invalid_value}

  @doc """
  Marks a labelled progress point. Returns `{:ok, seq, interval_ms}`
  where `interval_ms` is the monotonic time since the previous mark,
  or `nil` for the first mark.
  """
  @spec mark(name(), atom() | binary()) ::
          {:ok, pos_integer(), non_neg_integer() | nil}
          | {:error, :invalid_label | :not_started}
  def mark(name, label) when is_atom(name) do
    if valid_label?(label) do
      call(name, {:mark, label})
    else
      {:error, :invalid_label}
    end
  end

  ## Reads

  @doc """
  The most recent entries, oldest first. `limit` defaults to the
  whole ring and is clamped to the cap. Reads ETS directly; returns
  `[]` when the checkpoint is not started.
  """
  @spec recent(name(), pos_integer() | nil) :: [entry()]
  def recent(name, limit \\ nil) when is_atom(name) do
    entries =
      name
      |> table()
      |> :ets.tab2list()
      |> Enum.sort_by(fn {_slot, seq, _at, _kind, _payload} -> seq end)
      |> Enum.map(&to_entry/1)

    case limit do
      nil -> entries
      n when is_integer(n) and n > 0 -> Enum.take(entries, -n)
      _ -> entries
    end
  rescue
    ArgumentError -> []
  end

  @doc """
  Welford summary (`AEliteEstrangeira.Stats.summary/1`) merged with
  ring state: `:seq`, `:ring_size`, `:cap`, `:last_mark_mono_ms`
  and `:uptime_ms`, all monotonic.
  """
  @spec summary(name()) :: map() | {:error, :not_started}
  def summary(name) when is_atom(name), do: call(name, :summary)

  @doc "Plain-data snapshot of the ring and the statistics summary."
  @spec snapshot(name()) :: map() | {:error, :not_started}
  def snapshot(name) when is_atom(name), do: call(name, :snapshot)

  @doc """
  Replaces the checkpoint contents by replaying a `snapshot/1`.
  Entries beyond the instance cap keep only the most recent ones.
  """
  @spec restore(name(), map()) :: :ok | {:error, :invalid_snapshot | :not_started}
  def restore(name, snapshot) when is_atom(name) and is_map(snapshot) do
    if valid_snapshot?(snapshot) do
      call(name, {:restore, snapshot})
    else
      {:error, :invalid_snapshot}
    end
  end

  def restore(_name, _snapshot), do: {:error, :invalid_snapshot}

  @doc "Clears the ring, the statistics and the mark clock."
  @spec reset(name()) :: :ok | {:error, :not_started}
  def reset(name) when is_atom(name), do: call(name, :reset)

  ## Server

  @impl true
  def handle_call({:record, value}, _from, state) do
    {seq, state} = append(state, :value, value, now_ms())
    {:reply, {:ok, seq}, %{state | stats: Stats.push(state.stats, value)}}
  end

  def handle_call({:mark, label}, _from, state) do
    now = now_ms()

    interval =
      case state.last_mark_mono_ms do
        nil -> nil
        last -> max(now - last, 0)
      end

    {seq, state} = append(state, :mark, {label, interval}, now)

    stats = if interval, do: Stats.push(state.stats, interval), else: state.stats

    {:reply, {:ok, seq, interval}, %{state | stats: stats, last_mark_mono_ms: now}}
  end

  def handle_call(:summary, _from, state) do
    {:reply, summary_map(state), state}
  end

  def handle_call(:snapshot, _from, state) do
    snapshot = %{
      version: @snapshot_version,
      cap: state.cap,
      seq: state.seq,
      summary: Stats.summary(state.stats),
      entries: recent(state.name)
    }

    {:reply, snapshot, state}
  end

  def handle_call({:restore, snapshot}, _from, state) do
    :ets.delete_all_objects(state.table)

    entries =
      snapshot.entries
      |> Enum.sort_by(& &1.seq)
      |> Enum.take(-state.cap)

    state = %{
      state
      | stats: Stats.new(state.cap),
        seq: 0,
        last_mark_mono_ms: nil,
        started_mono_ms: now_ms()
    }

    state =
      Enum.reduce(entries, state, fn entry, state ->
        payload =
          case entry.kind do
            :value -> entry.value
            :mark -> {entry.label, entry.interval_ms}
          end

        :ets.insert(
          state.table,
          {slot(entry.seq, state.cap), entry.seq, entry.at_mono_ms, entry.kind, payload}
        )

        stats =
          cond do
            entry.kind == :value -> Stats.push(state.stats, entry.value)
            is_integer(entry.interval_ms) -> Stats.push(state.stats, entry.interval_ms)
            true -> state.stats
          end

        last_mark = if entry.kind == :mark, do: entry.at_mono_ms, else: state.last_mark_mono_ms

        %{state | stats: stats, seq: max(state.seq, entry.seq), last_mark_mono_ms: last_mark}
      end)

    {:reply, :ok, state}
  end

  def handle_call(:reset, _from, state) do
    :ets.delete_all_objects(state.table)

    state = %{
      state
      | stats: Stats.new(state.cap),
        seq: 0,
        last_mark_mono_ms: nil,
        started_mono_ms: now_ms()
    }

    {:reply, :ok, state}
  end

  ## Internals

  defp append(state, kind, payload, at_mono_ms) do
    seq = state.seq + 1
    :ets.insert(state.table, {slot(seq, state.cap), seq, at_mono_ms, kind, payload})
    {seq, %{state | seq: seq}}
  end

  defp summary_map(state) do
    state.stats
    |> Stats.summary()
    |> Map.merge(%{
      seq: state.seq,
      ring_size: :ets.info(state.table, :size),
      cap: state.cap,
      last_mark_mono_ms: state.last_mark_mono_ms,
      uptime_ms: max(now_ms() - state.started_mono_ms, 0)
    })
  end

  defp to_entry({_slot, seq, at_mono_ms, :value, value}) do
    %{seq: seq, at_mono_ms: at_mono_ms, kind: :value, value: value}
  end

  defp to_entry({_slot, seq, at_mono_ms, :mark, {label, interval_ms}}) do
    %{seq: seq, at_mono_ms: at_mono_ms, kind: :mark, label: label, interval_ms: interval_ms}
  end

  defp valid_snapshot?(%{version: @snapshot_version, entries: entries})
       when is_list(entries) and length(entries) <= @max_cap do
    Enum.all?(entries, &valid_entry?/1)
  end

  defp valid_snapshot?(_snapshot), do: false

  defp valid_entry?(%{seq: seq, at_mono_ms: at, kind: :value, value: value}) do
    is_integer(seq) and seq > 0 and is_integer(at) and is_number(value) and
      abs(value) <= @max_abs_value
  end

  defp valid_entry?(%{seq: seq, at_mono_ms: at, kind: :mark, label: label, interval_ms: interval}) do
    is_integer(seq) and seq > 0 and is_integer(at) and valid_label?(label) and
      (is_nil(interval) or (is_integer(interval) and interval >= 0))
  end

  defp valid_entry?(_entry), do: false

  defp call(name, message) do
    if Process.whereis(name) do
      GenServer.call(name, message)
    else
      {:error, :not_started}
    end
  catch
    :exit, _reason -> {:error, :not_started}
  end

  defp slot(seq, cap), do: rem(seq, cap)

  defp table(name), do: :"#{name}.Ring"

  defp valid_label?(label) when is_atom(label), do: label not in [nil, true, false]
  defp valid_label?(label) when is_binary(label), do: byte_size(label) in 1..@max_label_bytes
  defp valid_label?(_label), do: false

  defp clamp(value, min, max) when is_integer(value), do: value |> max(min) |> min(max)
  defp clamp(_value, min, _max), do: min

  defp now_ms, do: System.monotonic_time(:millisecond)
end
