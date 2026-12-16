defmodule AEliteEstrangeira.Illuminati.Beacon do
  @moduledoc """
  Periodicity analysis over a bounded series of timestamps.

  The output is a score, a classification, interval statistics, and a hash
  of the series. Raw timestamps are not echoed back.
  """

  @max_samples_ceiling 100_000
  @max_interval_ms 86_400_000

  @doc """
  Analyzes an enumerable of unix-millisecond timestamps.

  Options: `:max_samples` (3..#{@max_samples_ceiling}),
  `:min_interval_ms` (0..#{@max_interval_ms}),
  `:tolerance` (float, clamped to 0.01..0.5), and `:salt`.
  """
  @spec analyze(Enumerable.t(), keyword()) :: map()
  def analyze(timestamps, opts \\ []) when is_list(opts) do
    max_samples = clamp_int(Keyword.get(opts, :max_samples), 10_000, 3, @max_samples_ceiling)
    min_interval = clamp_int(Keyword.get(opts, :min_interval_ms), 1_000, 0, @max_interval_ms)
    tolerance = clamp_float(Keyword.get(opts, :tolerance), 0.1, 0.01, 0.5)
    salt = salt(opts)

    {kept, scanned, invalid, truncated} =
      Enum.reduce_while(timestamps, {[], 0, 0, false}, fn ts, {kept, scanned, invalid, _} ->
        cond do
          scanned >= max_samples -> {:halt, {kept, scanned, invalid, true}}
          is_integer(ts) and ts >= 0 -> {:cont, {[ts | kept], scanned + 1, invalid, false}}
          true -> {:cont, {kept, scanned + 1, invalid + 1, false}}
        end
      end)

    sorted = Enum.sort(kept)

    intervals =
      sorted
      |> Enum.chunk_every(2, 1, :discard)
      |> Enum.map(fn [a, b] -> min(b - a, @max_interval_ms) end)

    base = %{
      scanned: scanned,
      samples: length(sorted),
      invalid: invalid,
      truncated: truncated,
      series_hash: hash(Enum.map_join(sorted, ",", &Integer.to_string/1), salt)
    }

    if length(intervals) < 2 do
      Map.merge(base, %{
        classification: :insufficient,
        score: 0,
        median_interval_ms: List.first(intervals) || 0,
        mean_interval_ms: List.first(intervals) || 0,
        jitter_ratio: 0.0,
        regular_intervals: 0,
        intervals: length(intervals)
      })
    else
      median = median(intervals)
      mean = Enum.sum(intervals) / length(intervals)

      variance =
        Enum.sum(Enum.map(intervals, fn x -> (x - mean) * (x - mean) end)) / length(intervals)

      jitter = if mean > 0, do: :math.sqrt(variance) / mean, else: 0.0

      regular =
        Enum.count(intervals, fn x ->
          median > 0 and abs(x - median) <= max(median * tolerance, 1)
        end)

      regularity = regular / length(intervals)
      score = round(regularity * 70 + max(0.0, 1.0 - jitter) * 30) |> max(0) |> min(100)

      classification =
        cond do
          median < min_interval -> :burst
          score >= 80 -> :periodic
          score >= 50 -> :semi_periodic
          true -> :irregular
        end

      Map.merge(base, %{
        classification: classification,
        score: score,
        median_interval_ms: median,
        mean_interval_ms: round(mean),
        jitter_ratio: Float.round(min(jitter, 10.0), 4),
        regular_intervals: regular,
        intervals: length(intervals)
      })
    end
  end

  @doc """
  Streams a file whose lines start with a unix-millisecond timestamp
  (bare integer or first CSV column) into `analyze/2`.
  """
  @spec analyze_file(Path.t(), keyword()) :: {:ok, map()} | {:error, atom()}
  def analyze_file(path, opts \\ []) when is_binary(path) and is_list(opts) do
    max_samples = clamp_int(Keyword.get(opts, :max_samples), 10_000, 3, @max_samples_ceiling)

    if File.regular?(path) do
      timestamps =
        path
        |> File.stream!([], :line)
        |> Stream.take(max_samples + 1)
        |> Stream.map(fn line ->
          line |> String.trim() |> String.split(",", parts: 2) |> List.first() |> parse_int()
        end)

      {:ok, analyze(timestamps, opts)}
    else
      {:error, :not_found}
    end
  rescue
    e in File.Error -> {:error, e.reason}
  end

  defp parse_int(value) do
    case Integer.parse(value || "") do
      {n, ""} -> n
      _ -> :invalid
    end
  end

  defp median(values) do
    sorted = Enum.sort(values)
    count = length(sorted)
    middle = div(count, 2)

    if rem(count, 2) == 1 do
      Enum.at(sorted, middle)
    else
      div(Enum.at(sorted, middle - 1) + Enum.at(sorted, middle), 2)
    end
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

  defp clamp_float(value, _default, min, max) when is_float(value),
    do: value |> max(min) |> min(max)

  defp clamp_float(value, _default, min, max) when is_integer(value),
    do: value |> Kernel.*(1.0) |> max(min) |> min(max)

  defp clamp_float(_value, default, _min, _max), do: default
end
