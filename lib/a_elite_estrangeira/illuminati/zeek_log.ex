defmodule AEliteEstrangeira.Illuminati.ZeekLog do
  @moduledoc """
  Streaming summary of tab-separated network connection logs.

  Only counts, capped totals, and salted SHA-256 hashes leave this module.
  Hosts, protocol names, service names, and connection states are never
  returned in raw form.
  """

  @max_lines_ceiling 1_000_000
  @max_distinct_ceiling 10_000
  @max_counter_ceiling 1_000_000_000_000
  @max_duration_ms_ceiling 86_400_000

  @type summary :: %{
          lines: non_neg_integer(),
          records: non_neg_integer(),
          malformed: non_neg_integer(),
          headers: non_neg_integer(),
          distinct_origin_hashes: non_neg_integer(),
          distinct_responder_hashes: non_neg_integer(),
          distinct_overflow: non_neg_integer(),
          by_protocol_hash: %{optional(String.t()) => non_neg_integer()},
          by_service_hash: %{optional(String.t()) => non_neg_integer()},
          by_state_hash: %{optional(String.t()) => non_neg_integer()},
          total_origin_bytes: non_neg_integer(),
          total_responder_bytes: non_neg_integer(),
          total_duration_ms: non_neg_integer(),
          truncated: boolean()
        }

  @doc """
  Streams `path` line by line and returns a redacted summary.

  Options: `:max_lines` (clamped to 1..#{@max_lines_ceiling}),
  `:max_distinct` (clamped to 1..#{@max_distinct_ceiling}), and `:salt`.
  """
  @spec summarize_file(Path.t(), keyword()) :: {:ok, summary()} | {:error, atom()}
  def summarize_file(path, opts \\ []) when is_binary(path) and is_list(opts) do
    max_lines = clamp_int(Keyword.get(opts, :max_lines), 100_000, 1, @max_lines_ceiling)
    max_distinct = clamp_int(Keyword.get(opts, :max_distinct), 10_000, 1, @max_distinct_ceiling)
    salt = salt(opts)

    if File.regular?(path) do
      initial = %{
        fields: [],
        lines: 0,
        records: 0,
        malformed: 0,
        headers: 0,
        origins: MapSet.new(),
        responders: MapSet.new(),
        distinct_overflow: 0,
        by_protocol_hash: %{},
        by_service_hash: %{},
        by_state_hash: %{},
        total_origin_bytes: 0,
        total_responder_bytes: 0,
        total_duration_ms: 0,
        truncated: false
      }

      acc =
        path
        |> File.stream!([], :line)
        |> Enum.reduce_while(initial, fn line, acc ->
          if acc.lines >= max_lines do
            {:halt, %{acc | truncated: true}}
          else
            {:cont,
             consume(
               String.trim_trailing(line, "\n") |> String.trim_trailing("\r"),
               acc,
               salt,
               max_distinct
             )}
          end
        end)

      {:ok,
       %{
         lines: acc.lines,
         records: acc.records,
         malformed: acc.malformed,
         headers: acc.headers,
         distinct_origin_hashes: MapSet.size(acc.origins),
         distinct_responder_hashes: MapSet.size(acc.responders),
         distinct_overflow: acc.distinct_overflow,
         by_protocol_hash: acc.by_protocol_hash,
         by_service_hash: acc.by_service_hash,
         by_state_hash: acc.by_state_hash,
         total_origin_bytes: acc.total_origin_bytes,
         total_responder_bytes: acc.total_responder_bytes,
         total_duration_ms: acc.total_duration_ms,
         truncated: acc.truncated
       }}
    else
      {:error, :not_found}
    end
  rescue
    e in File.Error -> {:error, e.reason}
  end

  @doc "Parses one data line against `fields`, returning only hashed values and capped numbers."
  @spec parse_line(String.t(), [String.t()], keyword()) :: {:ok, map()} | :error
  def parse_line(line, fields, opts \\ [])
      when is_binary(line) and is_list(fields) and is_list(opts) do
    values = String.split(line, "\t")

    if fields == [] or length(values) != length(fields) do
      :error
    else
      row = Map.new(Enum.zip(fields, values))
      salt = salt(opts)

      {:ok,
       %{
         origin_hash: hash_or_nil(row["id.orig_h"], salt),
         responder_hash: hash_or_nil(row["id.resp_h"], salt),
         protocol_hash: hash_or_nil(row["proto"], salt),
         service_hash: hash_or_nil(row["service"], salt),
         state_hash: hash_or_nil(row["conn_state"], salt),
         origin_bytes: capped_int(row["orig_bytes"]),
         responder_bytes: capped_int(row["resp_bytes"]),
         duration_ms: duration_ms(row["duration"])
       }}
    end
  end

  defp consume("#fields\t" <> rest, acc, _salt, _max_distinct) do
    fields = rest |> String.split("\t") |> Enum.take(128)
    %{acc | lines: acc.lines + 1, headers: acc.headers + 1, fields: fields}
  end

  defp consume("#" <> _rest, acc, _salt, _max_distinct) do
    %{acc | lines: acc.lines + 1, headers: acc.headers + 1}
  end

  defp consume("", acc, _salt, _max_distinct) do
    %{acc | lines: acc.lines + 1, malformed: acc.malformed + 1}
  end

  defp consume(line, acc, salt, max_distinct) do
    case parse_line(line, acc.fields, salt: salt) do
      {:ok, rec} ->
        {origins, overflow1} = add_distinct(acc.origins, rec.origin_hash, max_distinct)
        {responders, overflow2} = add_distinct(acc.responders, rec.responder_hash, max_distinct)

        %{
          acc
          | lines: acc.lines + 1,
            records: acc.records + 1,
            origins: origins,
            responders: responders,
            distinct_overflow: acc.distinct_overflow + overflow1 + overflow2,
            by_protocol_hash: bump(acc.by_protocol_hash, rec.protocol_hash),
            by_service_hash: bump(acc.by_service_hash, rec.service_hash),
            by_state_hash: bump(acc.by_state_hash, rec.state_hash),
            total_origin_bytes: capped_add(acc.total_origin_bytes, rec.origin_bytes),
            total_responder_bytes: capped_add(acc.total_responder_bytes, rec.responder_bytes),
            total_duration_ms: capped_add(acc.total_duration_ms, rec.duration_ms)
        }

      :error ->
        %{acc | lines: acc.lines + 1, malformed: acc.malformed + 1}
    end
  end

  defp add_distinct(set, nil, _max), do: {set, 0}

  defp add_distinct(set, value, max) do
    cond do
      MapSet.member?(set, value) -> {set, 0}
      MapSet.size(set) >= max -> {set, 1}
      true -> {MapSet.put(set, value), 0}
    end
  end

  defp bump(map, nil), do: map
  defp bump(map, key), do: Map.update(map, key, 1, &min(&1 + 1, @max_counter_ceiling))

  defp capped_add(a, b), do: min(a + b, @max_counter_ceiling)

  defp capped_int(nil), do: 0
  defp capped_int("-"), do: 0

  defp capped_int(value) do
    case Integer.parse(value) do
      {n, _} -> n |> max(0) |> min(@max_counter_ceiling)
      :error -> 0
    end
  end

  defp duration_ms(nil), do: 0
  defp duration_ms("-"), do: 0

  defp duration_ms(value) do
    case Float.parse(value) do
      {seconds, _} ->
        seconds
        |> Kernel.*(1000)
        |> round()
        |> max(0)
        |> min(@max_duration_ms_ceiling)

      :error ->
        0
    end
  end

  defp hash_or_nil(nil, _salt), do: nil
  defp hash_or_nil("-", _salt), do: nil
  defp hash_or_nil("", _salt), do: nil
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
