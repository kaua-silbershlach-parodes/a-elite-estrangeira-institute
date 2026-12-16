defmodule AEliteEstrangeira.Alerts do
  @moduledoc false

  use GenServer

  require Logger

  @flatline_window_ms 60_000
  @spike_window_ms 60_000
  @spike_threshold 10
  @type_threshold 5
  @slow_window_ms 3_600_000
  @slow_threshold 20
  @check_interval_ms 10_000
  @log_check_interval_ms 60_000
  @log_volume_warn_bytes 10_485_760
  @log_max_age_days 30
  @log_files ["phx-start.log", "phx-err.log", "exe-out.log", "exe-err.log", "cargo-build.log"]
  @max_field_length 200
  @seen_table :a_elite_estrangeira_alerts_seen
  @seen_cap 10_000
  @invisible_chars ["\u{00AD}", "\u{200B}", "\u{200C}", "\u{200D}", "\u{2060}", "\u{FEFF}"]

  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, %{}, Keyword.put_new(opts, :name, __MODULE__))
  end

  def record(category, type, event_id, result) do
    GenServer.cast(
      __MODULE__,
      {:record, sanitize(category), sanitize(type), sanitize(event_id), sanitize(result),
       System.monotonic_time(:millisecond)}
    )
  end

  def sanitize(value) when is_binary(value) do
    value
    |> String.slice(0, @max_field_length)
    |> String.replace(~r/[\x00-\x1F\x7F]/, " ")
    |> String.replace(@invisible_chars, "")
  end

  def sanitize(_), do: "unknown"

  def path_hash(value) when is_binary(value) do
    :crypto.hash(:sha256, value) |> Base.encode16(case: :lower) |> binary_part(0, 16)
  end

  def path_hash(_), do: "unknown"

  def status do
    GenServer.call(__MODULE__, :status)
  end

  def reset do
    GenServer.call(__MODULE__, :reset)
  end

  @impl true
  def init(_) do
    ensure_seen_table()
    :timer.send_interval(@check_interval_ms, :check)
    :timer.send_interval(@log_check_interval_ms, :check_log_volume)
    {:ok, fresh_state()}
  end

  @impl true
  def handle_cast({:record, category, type, event_id, result, now}, state) do
    Logger.info("audit category=#{category} type=#{type} event=#{event_id} result=#{result}")

    interval = max(now - state.last_event_at, 0)

    state = %{
      state
      | last_event_at: now,
        flatline_alerted: false,
        interval_stats: AEliteEstrangeira.Stats.push(state.interval_stats, interval)
    }
    state = maybe_roll_error_window(state, now)
    state = maybe_roll_type_window(state, now)
    state = check_first_sighting(state, category, type, event_id)
    state = check_change(state, category, type)
    state = check_type_threshold(state, category, type, now)
    state = check_spike(state, result, now)
    state = check_slow_denied(state, result, now)
    {:noreply, state}
  end

  @impl true
  def handle_info(:check, state) do
    now = now_ms()
    state = check_flatline(state, now)
    state = check_supervisor_restarts(state)
    {:noreply, state}
  end

  def handle_info(:check_log_volume, state) do
    check_log_volume()
    {:noreply, state}
  end

  @impl true
  def handle_call(:status, _from, state) do
    {:reply, Map.put(state, :analytics, AEliteEstrangeira.Illuminati.Analytics.mission_summary(state.error_count, state.denied_count, 0)), state}
  end

  def handle_call(:reset, _from, _state) do
    ensure_seen_table()
    :ets.delete_all_objects(@seen_table)
    {:reply, :ok, fresh_state()}
  end

  defp fresh_state do
    %{
      last_event_at: now_ms(),
      error_count: 0,
      error_window_start: now_ms(),
      type_counts: %{},
      type_window_start: now_ms(),
      denied_count: 0,
      denied_window_start: now_ms(),
      flatline_alerted: false,
      supervisor_pids: %{},
      interval_stats: AEliteEstrangeira.Stats.new(100)
    }
  end

  defp check_flatline(state, now) do
    if not state.flatline_alerted and now - state.last_event_at > @flatline_window_ms do
      Logger.warning("alert flatline no events for #{@flatline_window_ms} ms")
      %{state | flatline_alerted: true}
    else
      state
    end
  end

  defp check_spike(state, result, now) do
    if result in ["error", "denied"] do
      count = state.error_count + 1

      if count >= @spike_threshold do
        Logger.warning("alert spike #{count} errors in #{@spike_window_ms} ms")
        %{state | error_count: 0, error_window_start: now}
      else
        %{state | error_count: count}
      end
    else
      state
    end
  end

  defp check_slow_denied(state, result, now) do
    state = maybe_roll_slow_window(state, now)

    if result in ["error", "denied"] do
      count = state.denied_count + 1

      if count >= @slow_threshold do
        Logger.warning("alert slow_enumeration #{count} denied in #{@slow_window_ms} ms")
        %{state | denied_count: 0, denied_window_start: now}
      else
        %{state | denied_count: count}
      end
    else
      state
    end
  end

  defp check_first_sighting(state, category, type, event_id)
       when category in ["route", "host"] do
    key = {:key, category, type, event_id}

    case mark_seen(key) do
      :known ->
        state

      :new ->
        Logger.warning("alert first_sighting category=#{category} type=#{type} event=#{event_id}")
        state
    end
  end

  defp check_first_sighting(state, _category, _type, _event_id), do: state

  defp check_change(state, category, type) do
    type_key = {:type, category, type}

    case mark_seen(type_key) do
      :known ->
        state

      :new ->
        Logger.warning("alert change category=#{category} type=#{type}")
        state
    end
  end

  defp check_type_threshold(state, category, type, now) do
    type_key = {category, type}
    count = Map.get(state.type_counts, type_key, 0) + 1

    if count >= @type_threshold do
      Logger.warning(
        "alert threshold category=#{category} type=#{type} count=#{count} in #{@spike_window_ms} ms"
      )

      %{state | type_counts: Map.put(state.type_counts, type_key, 0), type_window_start: now}
    else
      %{state | type_counts: Map.put(state.type_counts, type_key, count)}
    end
  end

  defp check_supervisor_restarts(state) do
    current = supervisor_pids()

    if map_size(state.supervisor_pids) == 0 do
      %{state | supervisor_pids: current}
    else
      restarted =
        Enum.filter(current, fn {id, pid} ->
          case Map.fetch(state.supervisor_pids, id) do
            {:ok, ^pid} -> false
            {:ok, _old} -> true
            :error -> true
          end
        end)

      for {id, _pid} <- restarted do
        Logger.warning("alert supervisor_restart child=#{id}")
      end

      %{state | supervisor_pids: current}
    end
  end

  defp check_log_volume do
    for file <- @log_files do
      case File.stat(file, time: :posix) do
        {:ok, %{size: size, mtime: mtime}} ->
          if size > @log_volume_warn_bytes do
            Logger.warning("alert log_volume file=#{file} size=#{size}")
          end

          age_days = (System.system_time(:second) - mtime) / 86_400

          if age_days > @log_max_age_days do
            Logger.warning("alert log_rotation file=#{file} age_days=#{trunc(age_days)}")
          end

        {:error, _} ->
          :ok
      end
    end
  end

  defp supervisor_pids do
    case Process.whereis(AEliteEstrangeira.Supervisor) do
      nil ->
        %{}

      sup ->
        sup
        |> Supervisor.which_children()
        |> Map.new(fn {id, pid, _type, _mods} -> {id, pid} end)
    end
  end

  defp maybe_roll_error_window(%{error_window_start: start} = state, now) do
    if now - start >= @spike_window_ms do
      %{state | error_window_start: now, error_count: 0}
    else
      state
    end
  end

  defp maybe_roll_type_window(%{type_window_start: start} = state, now) do
    if now - start >= @spike_window_ms do
      %{state | type_window_start: now, type_counts: %{}}
    else
      state
    end
  end

  defp maybe_roll_slow_window(%{denied_window_start: start} = state, now) do
    if now - start >= @slow_window_ms do
      %{state | denied_window_start: now, denied_count: 0}
    else
      state
    end
  end

  defp now_ms, do: System.monotonic_time(:millisecond)
  # First-seen registry: atomic insert in a bounded ETS table.
  # Keys carry category, type and event id only, never raw values.
  defp ensure_seen_table do
    case :ets.whereis(@seen_table) do
      :undefined ->
        :ets.new(@seen_table, [:named_table, :public, :set, read_concurrency: true])

      _tid ->
        @seen_table
    end
  end

  defp mark_seen(key) do
    ensure_seen_table()

    if :ets.insert_new(@seen_table, {key, now_ms()}) do
      trim_seen_table()
      :new
    else
      :known
    end
  end

  defp trim_seen_table do
    size = :ets.info(@seen_table, :size)

    if size > @seen_cap do
      excess = size - @seen_cap

      oldest =
        :ets.foldl(
          fn {key, seen_at}, acc -> [{seen_at, key} | acc] end,
          [],
          @seen_table
        )
        |> Enum.sort()
        |> Enum.take(excess)

      Enum.each(oldest, fn {_seen_at, key} -> :ets.delete(@seen_table, key) end)
    end

    :ok
  end
end
