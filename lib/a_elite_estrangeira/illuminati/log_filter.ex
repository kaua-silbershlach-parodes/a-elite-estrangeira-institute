defmodule AEliteEstrangeira.Illuminati.LogFilter do
  @moduledoc """
  Bounded filtering over log events with redacted output.

  Matching may inspect raw fields in memory, but results carry only
  timestamps, numeric levels, counts, and salted SHA-256 hashes.
  """

  @max_scanned_ceiling 1_000_000
  @max_results_ceiling 10_000
  @max_kinds 128

  @levels %{
    "trace" => 0,
    "debug" => 1,
    "info" => 2,
    "warn" => 3,
    "warning" => 3,
    "error" => 4,
    "critical" => 5,
    "fatal" => 5
  }

  @doc """
  Filters an enumerable of event maps (`:ts`, `:level`, `:kind`, `:actor`,
  `:message`; atom or string keys).

  Criteria (all optional): `:kinds` (list, capped), `:min_level` (integer
  or level name), `:since_ms`, `:until_ms`, and `:actor`.
  Options: `:max_scanned`, `:max_results`, `:salt` — all clamped.
  """
  @spec filter(Enumerable.t(), map(), keyword()) :: map()
  def filter(events, criteria \\ %{}, opts \\ [])
      when is_map(criteria) and is_list(opts) do
    max_scanned = clamp_int(Keyword.get(opts, :max_scanned), 100_000, 1, @max_scanned_ceiling)
    max_results = clamp_int(Keyword.get(opts, :max_results), 1_000, 1, @max_results_ceiling)
    salt = salt(opts)
    kinds = criteria_kinds(criteria)
    min_level = level_value(Map.get(criteria, :min_level))
    since_ms = integer_or_nil(Map.get(criteria, :since_ms))
    until_ms = integer_or_nil(Map.get(criteria, :until_ms))
    actor = binary_or_nil(Map.get(criteria, :actor))

    initial = %{scanned: 0, matched: 0, results: [], truncated: false, results_truncated: false}

    acc =
      Enum.reduce_while(events, initial, fn event, acc ->
        cond do
          acc.scanned >= max_scanned ->
            {:halt, %{acc | truncated: true}}

          acc.matched >= max_results ->
            {:halt, %{acc | results_truncated: true}}

          true ->
            acc = %{acc | scanned: acc.scanned + 1}

            if matches?(event, kinds, min_level, since_ms, until_ms, actor) do
              {:cont,
               %{acc | matched: acc.matched + 1, results: [redact(event, salt) | acc.results]}}
            else
              {:cont, acc}
            end
        end
      end)

    %{
      scanned: acc.scanned,
      matched: acc.matched,
      truncated: acc.truncated,
      results_truncated: acc.results_truncated,
      results: Enum.reverse(acc.results)
    }
  end

  @doc """
  Streams a CSV file of `ts_ms,level,kind,actor,message` lines through
  `filter/3`. The message may contain commas; it is only ever hashed.
  """
  @spec filter_file(Path.t(), map(), keyword()) :: {:ok, map()} | {:error, atom()}
  def filter_file(path, criteria \\ %{}, opts \\ [])
      when is_binary(path) and is_map(criteria) and is_list(opts) do
    max_scanned = clamp_int(Keyword.get(opts, :max_scanned), 100_000, 1, @max_scanned_ceiling)

    if File.regular?(path) do
      events =
        path
        |> File.stream!([], :line)
        |> Stream.take(max_scanned + 1)
        |> Stream.map(&parse_csv_line/1)

      {:ok, filter(events, criteria, opts)}
    else
      {:error, :not_found}
    end
  rescue
    e in File.Error -> {:error, e.reason}
  end

  @doc "Maps a level name or integer to a clamped integer level, or `nil`."
  @spec level_value(term()) :: non_neg_integer() | nil
  def level_value(value) when is_integer(value), do: value |> max(0) |> min(5)

  def level_value(value) when is_binary(value),
    do: Map.get(@levels, String.downcase(String.trim(value)))

  def level_value(_value), do: nil

  defp parse_csv_line(line) do
    case line
         |> String.trim_trailing("\n")
         |> String.trim_trailing("\r")
         |> String.split(",", parts: 5) do
      [ts, level, kind, actor, message] ->
        case Integer.parse(ts) do
          {value, ""} -> %{ts: value, level: level, kind: kind, actor: actor, message: message}
          _ -> %{}
        end

      _ ->
        %{}
    end
  end

  defp matches?(event, kinds, min_level, since_ms, until_ms, actor) when is_map(event) do
    ts = integer_or_nil(field(event, :ts))
    level = level_value(field(event, :level))
    kind = binary_or_nil(field(event, :kind))
    event_actor = binary_or_nil(field(event, :actor))

    (kinds == nil or kind in kinds) and
      (min_level == nil or (level != nil and level >= min_level)) and
      (since_ms == nil or (ts != nil and ts >= since_ms)) and
      (until_ms == nil or (ts != nil and ts <= until_ms)) and
      (actor == nil or event_actor == actor)
  end

  defp matches?(_event, _kinds, _min_level, _since_ms, _until_ms, _actor), do: false

  defp redact(event, salt) do
    message = binary_or_nil(field(event, :message)) || ""

    %{
      ts: integer_or_nil(field(event, :ts)),
      level: level_value(field(event, :level)),
      kind_hash: hash_or_nil(binary_or_nil(field(event, :kind)), salt),
      actor_hash: hash_or_nil(binary_or_nil(field(event, :actor)), salt),
      message_hash: hash(message, salt),
      message_bytes: min(byte_size(message), 65_536)
    }
  end

  defp criteria_kinds(criteria) do
    case Map.get(criteria, :kinds) do
      kinds when is_list(kinds) ->
        kinds |> Enum.filter(&is_binary/1) |> Enum.take(@max_kinds)

      _ ->
        nil
    end
  end

  defp field(event, key), do: Map.get(event, key) || Map.get(event, Atom.to_string(key))

  defp integer_or_nil(value) when is_integer(value), do: value
  defp integer_or_nil(_value), do: nil

  defp binary_or_nil(value) when is_binary(value) and value != "", do: value
  defp binary_or_nil(_value), do: nil

  defp hash_or_nil(nil, _salt), do: nil
  defp hash_or_nil(value, salt), do: hash(value, salt)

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
