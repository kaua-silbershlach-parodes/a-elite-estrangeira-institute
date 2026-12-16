defmodule AEliteEstrangeira.Illuminati.LogParser do
  @moduledoc """
  Generic log-line parser with fully redacted output.

  Key/value pairs are reported under a hash of the key, with a hash and
  byte count of the value. Plain lines report only a hash, a byte count,
  a detected level, and whether a timestamp prefix was present.
  """

  @max_lines_ceiling 1_000_000
  @max_line_bytes_ceiling 65_536
  @max_pairs 64

  @pair_regex ~r/([A-Za-z][\w.-]{0,63})=("[^"]{0,4096}"|\S{1,4096})/
  @timestamp_regex ~r/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/
  @level_regex ~r/\b(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)\b/i

  @doc """
  Parses one line. Options: `:max_line_bytes` (64..#{@max_line_bytes_ceiling}),
  `:max_pairs` (1..#{@max_pairs}), and `:salt`.
  """
  @spec parse_line(String.t(), keyword()) :: map()
  def parse_line(line, opts \\ []) when is_binary(line) and is_list(opts) do
    max_line_bytes =
      clamp_int(Keyword.get(opts, :max_line_bytes), 8_192, 64, @max_line_bytes_ceiling)

    max_pairs = clamp_int(Keyword.get(opts, :max_pairs), 32, 1, @max_pairs)
    salt = salt(opts)
    bytes = byte_size(line)
    kept = binary_part(line, 0, min(bytes, max_line_bytes))

    pairs =
      @pair_regex
      |> Regex.scan(kept, capture: :all_but_first)
      |> Enum.take(max_pairs)

    fields =
      Map.new(pairs, fn [key, value] ->
        clean = String.trim(value, "\"")
        {hash(key, salt), %{hash: hash(clean, salt), bytes: min(byte_size(clean), 4_096)}}
      end)

    %{
      format: if(pairs == [], do: :plain, else: :key_value),
      field_count: map_size(fields),
      fields: fields,
      level: detect_level(kept),
      has_timestamp: Regex.match?(@timestamp_regex, kept),
      line_hash: hash(kept, salt),
      bytes: min(bytes, @max_line_bytes_ceiling),
      truncated: bytes > max_line_bytes
    }
  end

  @doc "Hash under which a field key appears in `parse_line/2` output."
  @spec field_hash(String.t(), keyword()) :: String.t()
  def field_hash(key, opts \\ []) when is_binary(key) and is_list(opts) do
    hash(key, salt(opts))
  end

  @doc """
  Streams `path` and returns counts by format and level only.
  Options: `:max_lines` (1..#{@max_lines_ceiling}) plus `parse_line/2` options.
  """
  @spec summarize_file(Path.t(), keyword()) :: {:ok, map()} | {:error, atom()}
  def summarize_file(path, opts \\ []) when is_binary(path) and is_list(opts) do
    max_lines = clamp_int(Keyword.get(opts, :max_lines), 100_000, 1, @max_lines_ceiling)

    if File.regular?(path) do
      initial = %{
        lines: 0,
        empty_lines: 0,
        key_value_lines: 0,
        plain_lines: 0,
        timestamped_lines: 0,
        truncated_lines: 0,
        total_fields: 0,
        by_level: %{},
        truncated: false
      }

      acc =
        path
        |> File.stream!([], :line)
        |> Enum.reduce_while(initial, fn raw, acc ->
          if acc.lines >= max_lines do
            {:halt, %{acc | truncated: true}}
          else
            line = raw |> String.trim_trailing("\n") |> String.trim_trailing("\r")
            parsed = parse_line(line, opts)

            {:cont,
             %{
               acc
               | lines: acc.lines + 1,
                 empty_lines: acc.empty_lines + if(line == "", do: 1, else: 0),
                 key_value_lines:
                   acc.key_value_lines + if(parsed.format == :key_value, do: 1, else: 0),
                 plain_lines: acc.plain_lines + if(parsed.format == :plain, do: 1, else: 0),
                 timestamped_lines:
                   acc.timestamped_lines + if(parsed.has_timestamp, do: 1, else: 0),
                 truncated_lines: acc.truncated_lines + if(parsed.truncated, do: 1, else: 0),
                 total_fields: min(acc.total_fields + parsed.field_count, 10_000_000),
                 by_level: bump_level(acc.by_level, parsed.level)
             }}
          end
        end)

      {:ok, acc}
    else
      {:error, :not_found}
    end
  rescue
    e in File.Error -> {:error, e.reason}
  end

  defp detect_level(line) do
    case Regex.run(@level_regex, line, capture: :all_but_first) do
      [level] ->
        case String.downcase(level) do
          "trace" -> :trace
          "debug" -> :debug
          "info" -> :info
          "warn" -> :warn
          "warning" -> :warn
          "error" -> :error
          "critical" -> :critical
          "fatal" -> :critical
          _ -> nil
        end

      _ ->
        nil
    end
  end

  defp bump_level(map, nil), do: map
  defp bump_level(map, level), do: Map.update(map, level, 1, &(&1 + 1))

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
