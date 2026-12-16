defmodule AEliteEstrangeira.Illuminati.Sessionizer do
  @moduledoc """
  Groups timestamped events into sessions per actor.

  Actors and kinds appear only as salted SHA-256 hashes; sessions carry
  capped counts and durations.
  """

  @max_events_ceiling 100_000
  @max_sessions_ceiling 10_000
  @max_gap_ms 86_400_000
  @max_duration_ms 31_536_000_000

  @doc """
  Sessionizes an enumerable of maps with `:ts` (unix milliseconds),
  `:actor`, and `:kind` keys (atom or string keys). A new session starts
  when the gap since the actor's previous event exceeds `:gap_ms`.

  Options: `:gap_ms`, `:max_events`, `:max_sessions`, `:salt` — all clamped.
  """
  @spec sessionize(Enumerable.t(), keyword()) :: map()
  def sessionize(events, opts \\ []) when is_list(opts) do
    gap_ms = clamp_int(Keyword.get(opts, :gap_ms), 1_800_000, 1_000, @max_gap_ms)
    max_events = clamp_int(Keyword.get(opts, :max_events), 10_000, 1, @max_events_ceiling)
    max_sessions = clamp_int(Keyword.get(opts, :max_sessions), 1_000, 1, @max_sessions_ceiling)
    salt = salt(opts)

    {kept, scanned, invalid, truncated} =
      Enum.reduce_while(events, {[], 0, 0, false}, fn event, {kept, scanned, invalid, _} ->
        cond do
          scanned >= max_events ->
            {:halt, {kept, scanned, invalid, true}}

          true ->
            case normalize(event, salt) do
              {:ok, item} -> {:cont, {[item | kept], scanned + 1, invalid, false}}
              :error -> {:cont, {kept, scanned + 1, invalid + 1, false}}
            end
        end
      end)

    sessions =
      kept
      |> Enum.group_by(& &1.actor_hash)
      |> Enum.flat_map(fn {actor_hash, items} ->
        items
        |> Enum.sort_by(& &1.ts)
        |> split_sessions(gap_ms)
        |> Enum.map(&summarize_session(actor_hash, &1, salt))
      end)
      |> Enum.sort_by(& &1.start_ms)

    %{
      scanned: scanned,
      accepted: length(kept),
      invalid: invalid,
      truncated: truncated,
      actors: kept |> Enum.map(& &1.actor_hash) |> Enum.uniq() |> length(),
      session_count: length(sessions),
      sessions_truncated: length(sessions) > max_sessions,
      sessions: Enum.take(sessions, max_sessions)
    }
  end

  @doc """
  Streams a CSV file of `ts_ms,actor,kind` lines into `sessionize/2`.
  """
  @spec sessionize_file(Path.t(), keyword()) :: {:ok, map()} | {:error, atom()}
  def sessionize_file(path, opts \\ []) when is_binary(path) and is_list(opts) do
    max_events = clamp_int(Keyword.get(opts, :max_events), 10_000, 1, @max_events_ceiling)

    if File.regular?(path) do
      events =
        path
        |> File.stream!([], :line)
        |> Stream.take(max_events + 1)
        |> Stream.map(&parse_csv_line/1)

      {:ok, sessionize(events, opts)}
    else
      {:error, :not_found}
    end
  rescue
    e in File.Error -> {:error, e.reason}
  end

  defp parse_csv_line(line) do
    case line |> String.trim() |> String.split(",", parts: 3) do
      [ts, actor, kind] ->
        case Integer.parse(ts) do
          {value, ""} -> %{ts: value, actor: actor, kind: kind}
          _ -> %{}
        end

      _ ->
        %{}
    end
  end

  defp normalize(event, salt) when is_map(event) do
    ts = Map.get(event, :ts) || Map.get(event, "ts")
    actor = Map.get(event, :actor) || Map.get(event, "actor")
    kind = Map.get(event, :kind) || Map.get(event, "kind")

    if is_integer(ts) and ts >= 0 and is_binary(actor) and actor != "" do
      {:ok,
       %{
         ts: ts,
         actor_hash: hash(actor, salt),
         kind_hash: if(is_binary(kind) and kind != "", do: hash(kind, salt), else: nil)
       }}
    else
      :error
    end
  end

  defp normalize(_event, _salt), do: :error

  defp split_sessions([], _gap_ms), do: []

  defp split_sessions([first | rest], gap_ms) do
    {sessions, current, _last_ts} =
      Enum.reduce(rest, {[], [first], first.ts}, fn item, {sessions, current, last_ts} ->
        if item.ts - last_ts > gap_ms do
          {[Enum.reverse(current) | sessions], [item], item.ts}
        else
          {sessions, [item | current], item.ts}
        end
      end)

    Enum.reverse([Enum.reverse(current) | sessions])
  end

  defp summarize_session(actor_hash, items, salt) do
    start_ms = List.first(items).ts
    end_ms = List.last(items).ts

    by_kind_hash =
      Enum.reduce(items, %{}, fn item, acc ->
        case item.kind_hash do
          nil -> acc
          key -> Map.update(acc, key, 1, &(&1 + 1))
        end
      end)

    %{
      actor_hash: actor_hash,
      session_hash: hash(actor_hash <> ":" <> Integer.to_string(start_ms), salt),
      start_ms: start_ms,
      end_ms: end_ms,
      duration_ms: min(end_ms - start_ms, @max_duration_ms),
      event_count: length(items),
      by_kind_hash: by_kind_hash
    }
  end

  defp hash(value, salt) do
    :crypto.hash(:sha256, salt <> <<0>> <> value) |> Base.encode16(case: :lower)
  end

  defp salt(opts) do
    case Keyword.get(opts, :salt) do
      value when is_binary(value) -> value
      _ -> ""
    end
  end

  defp clamp_int(value, _default, min, max) when is_integer(value),
    do: value |> max(min) |> min(max)

  defp clamp_int(_value, default, _min, _max), do: default
end
