defmodule AEliteEstrangeira.Illuminati.WinEvent do
  @moduledoc """
  Bounded parsing of structured operating-system event records.

  Numeric identifiers and levels are reported as capped integers; channel,
  provider, and host values appear only as salted SHA-256 hashes. Both
  XML-tagged and `key=value` renderings of a record are accepted.
  """

  @max_lines_ceiling 1_000_000
  @max_line_bytes_ceiling 65_536
  @max_event_id 65_535

  @doc """
  Parses one event record line. Options: `:max_line_bytes`
  (64..#{@max_line_bytes_ceiling}) and `:salt`.
  """
  @spec parse_line(String.t(), keyword()) :: map()
  def parse_line(line, opts \\ []) when is_binary(line) and is_list(opts) do
    max_line_bytes =
      clamp_int(Keyword.get(opts, :max_line_bytes), 16_384, 64, @max_line_bytes_ceiling)

    salt = salt(opts)
    bytes = byte_size(line)
    kept = binary_part(line, 0, min(bytes, max_line_bytes))

    event_id = kept |> field_value("EventID") |> parse_capped(@max_event_id)
    level = kept |> field_value("Level") |> parse_capped(5)
    channel = field_value(kept, "Channel")
    provider = provider_value(kept)
    computer = field_value(kept, "Computer")
    has_time = field_value(kept, "TimeCreated") != nil or String.contains?(kept, "SystemTime=")

    present =
      [event_id, level, channel, provider, computer]
      |> Enum.count(&(not is_nil(&1)))

    %{
      valid: event_id != nil,
      event_id: event_id,
      level: level,
      channel_hash: hash_or_nil(channel, salt),
      provider_hash: hash_or_nil(provider, salt),
      computer_hash: hash_or_nil(computer, salt),
      has_timestamp: has_time,
      fields_present: present,
      line_hash: hash(kept, salt),
      bytes: min(bytes, @max_line_bytes_ceiling),
      truncated: bytes > max_line_bytes
    }
  end

  @doc """
  Streams `path` (one record per line) and returns counts by event id,
  level, and channel hash. Options: `:max_lines`
  (1..#{@max_lines_ceiling}) plus `parse_line/2` options.
  """
  @spec summarize_file(Path.t(), keyword()) :: {:ok, map()} | {:error, atom()}
  def summarize_file(path, opts \\ []) when is_binary(path) and is_list(opts) do
    max_lines = clamp_int(Keyword.get(opts, :max_lines), 100_000, 1, @max_lines_ceiling)

    if File.regular?(path) do
      initial = %{
        lines: 0,
        valid: 0,
        malformed: 0,
        truncated_lines: 0,
        by_event_id: %{},
        by_level: %{},
        by_channel_hash: %{},
        distinct_computer_hashes: MapSet.new(),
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
            {:cont, consume(parsed, acc)}
          end
        end)

      {:ok,
       %{
         lines: acc.lines,
         valid: acc.valid,
         malformed: acc.malformed,
         truncated_lines: acc.truncated_lines,
         by_event_id: acc.by_event_id,
         by_level: acc.by_level,
         by_channel_hash: acc.by_channel_hash,
         distinct_computer_hashes: MapSet.size(acc.distinct_computer_hashes),
         truncated: acc.truncated
       }}
    else
      {:error, :not_found}
    end
  rescue
    e in File.Error -> {:error, e.reason}
  end

  defp consume(parsed, acc) do
    computers =
      case parsed.computer_hash do
        nil ->
          acc.distinct_computer_hashes

        value ->
          if MapSet.size(acc.distinct_computer_hashes) >= 10_000,
            do: acc.distinct_computer_hashes,
            else: MapSet.put(acc.distinct_computer_hashes, value)
      end

    %{
      acc
      | lines: acc.lines + 1,
        valid: acc.valid + if(parsed.valid, do: 1, else: 0),
        malformed: acc.malformed + if(parsed.valid, do: 0, else: 1),
        truncated_lines: acc.truncated_lines + if(parsed.truncated, do: 1, else: 0),
        by_event_id: bump(acc.by_event_id, parsed.event_id),
        by_level: bump(acc.by_level, parsed.level),
        by_channel_hash: bump(acc.by_channel_hash, parsed.channel_hash),
        distinct_computer_hashes: computers
    }
  end

  defp bump(map, nil), do: map
  defp bump(map, key), do: Map.update(map, key, 1, &(&1 + 1))

  # Accepts <Name>value</Name>, Name=value, and Name="value" forms.
  defp field_value(text, name) do
    xml = Regex.compile!("<" <> name <> "(?:\\s[^>]*)?>([^<]{1,512})</" <> name <> ">")
    kv = Regex.compile!("(?:^|[\\s,;])" <> name <> "=\"?([^\"\\s,;<]{1,512})")

    case Regex.run(xml, text, capture: :all_but_first) do
      [value] ->
        value

      _ ->
        case Regex.run(kv, text, capture: :all_but_first) do
          [value] -> value
          _ -> nil
        end
    end
  end

  defp provider_value(text) do
    case Regex.run(~r/<Provider[^>]*\bName="([^"]{1,512})"/, text, capture: :all_but_first) do
      [value] -> value
      _ -> field_value(text, "Provider")
    end
  end

  defp parse_capped(nil, _max), do: nil

  defp parse_capped(value, max) do
    case Integer.parse(String.trim(value)) do
      {n, ""} -> n |> max(0) |> min(max)
      _ -> nil
    end
  end

  defp hash_or_nil(nil, _salt), do: nil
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
