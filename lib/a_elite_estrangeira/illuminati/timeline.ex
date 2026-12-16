defmodule AEliteEstrangeira.Illuminati.Timeline do
  @moduledoc """
  Bounded timeline bucketing over timestamped events.

  Kinds and actors are returned only as salted SHA-256 hashes; timestamps,
  counts, spans, and gaps are capped integers.
  """

  @max_events_ceiling 100_000
  @max_buckets_ceiling 10_000
  @max_window_ms 86_400_000
  @max_span_ms 31_536_000_000

  @doc """
  Builds a timeline from an enumerable of maps with `:ts` (unix milliseconds),
  `:kind`, and `:actor` keys (atom or string keys).

  Options: `:max_events`, `:window_ms`, `:gap_ms`, `:max_buckets`, `:salt`.
  All numeric options are clamped to closed ceilings.
  """
  @spec build(Enumerable.t(), keyword()) :: map()
  def build(events, opts \\ []) when is_list(opts) do
    max_events = clamp_int(Keyword.get(opts, :max_events), 10_000, 1, @max_events_ceiling)
    window_ms = clamp_int(Keyword.get(opts, :window_ms), 60_000, 1_000, @max_window_ms)
    gap_ms = clamp_int(Keyword.get(opts, :gap_ms), 300_000, 1_000, @max_window_ms)
    max_buckets = clamp_int(Keyword.get(opts, :max_buckets), 1_000, 1, @max_buckets_ceiling)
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

    sorted = Enum.sort_by(kept, & &1.ts)
    timestamps = Enum.map(sorted, & &1.ts)

    buckets =
      sorted
      |> Enum.group_by(fn item -> div(item.ts, window_ms) * window_ms end)
      |> Enum.sort_by(fn {start, _} -> start end)
      |> Enum.map(fn {start, items} ->
        %{
          start_ms: start,
          count: length(items),
          distinct_actor_hashes:
            items
            |> Enum.map(& &1.actor_hash)
            |> Enum.reject(&is_nil/1)
            |> Enum.uniq()
            |> length(),
          by_kind_hash: count_by(items, & &1.kind_hash)
        }
      end)

    gaps =
      timestamps
      |> Enum.chunk_every(2, 1, :discard)
      |> Enum.map(fn [a, b] -> b - a end)

    %{
      scanned: scanned,
      accepted: length(sorted),
      invalid: invalid,
      truncated: truncated,
      window_ms: window_ms,
      first_ms: List.first(timestamps),
      last_ms: List.last(timestamps),
      span_ms: span(timestamps),
      gap_count: Enum.count(gaps, &(&1 > gap_ms)),
      max_gap_ms: gaps |> Enum.max(fn -> 0 end) |> min(@max_span_ms),
      distinct_actor_hashes:
        sorted |> Enum.map(& &1.actor_hash) |> Enum.reject(&is_nil/1) |> Enum.uniq() |> length(),
      by_kind_hash: count_by(sorted, & &1.kind_hash),
      buckets: Enum.take(buckets, max_buckets),
      buckets_truncated: length(buckets) > max_buckets
    }
  end

  @doc """
  Streams a CSV file of `ts_ms,kind,actor` lines into `build/2`.
  Reading stops after the clamped `:max_events` limit.
  """
  @spec summarize_file(Path.t(), keyword()) :: {:ok, map()} | {:error, atom()}
  def summarize_file(path, opts \\ []) when is_binary(path) and is_list(opts) do
    max_events = clamp_int(Keyword.get(opts, :max_events), 10_000, 1, @max_events_ceiling)

    if File.regular?(path) do
      events =
        path
        |> File.stream!([], :line)
        |> Stream.take(max_events + 1)
        |> Stream.map(&parse_csv_line/1)

      {:ok, build(events, opts)}
    else
      {:error, :not_found}
    end
  rescue
    e in File.Error -> {:error, e.reason}
  end

  defp parse_csv_line(line) do
    case line |> String.trim() |> String.split(",", parts: 3) do
      [ts, kind, actor] ->
        case Integer.parse(ts) do
          {value, ""} -> %{ts: value, kind: kind, actor: actor}
          _ -> %{}
        end

      _ ->
        %{}
    end
  end

  defp normalize(event, salt) when is_map(event) do
    ts = Map.get(event, :ts) || Map.get(event, "ts")

    if is_integer(ts) and ts >= 0 do
      {:ok,
       %{
         ts: ts,
         kind_hash: hash_or_nil(Map.get(event, :kind) || Map.get(event, "kind"), salt),
         actor_hash: hash_or_nil(Map.get(event, :actor) || Map.get(event, "actor"), salt)
       }}
    else
      :error
    end
  end

  defp normalize(_event, _salt), do: :error

  defp span([]), do: 0
  defp span([_single]), do: 0
  defp span(timestamps), do: min(List.last(timestamps) - List.first(timestamps), @max_span_ms)

  defp count_by(items, fun) do
    Enum.reduce(items, %{}, fn item, acc ->
      case fun.(item) do
        nil -> acc
        key -> Map.update(acc, key, 1, &(&1 + 1))
      end
    end)
  end

  defp hash_or_nil(value, salt) when is_binary(value) and value != "",
    do: :crypto.hash(:sha256, salt <> <<0>> <> value) |> Base.encode16(case: :lower)

  defp hash_or_nil(_value, _salt), do: nil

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
