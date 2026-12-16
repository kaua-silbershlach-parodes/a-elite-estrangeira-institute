defmodule AEliteEstrangeira.Illuminati.LogReader do
  @moduledoc """
  Streaming line reader that reports only counts, byte sizes, and hashes.

  Raw line content never leaves this module. A rolling hash chain makes any
  reordering or substitution of lines visible in the summary.
  """

  @max_lines_ceiling 1_000_000
  @max_line_bytes_ceiling 65_536
  @max_total_bytes 1_000_000_000_000

  @doc """
  Streams `path` and summarizes it.

  Options: `:max_lines` (1..#{@max_lines_ceiling}),
  `:max_line_bytes` (64..#{@max_line_bytes_ceiling}), and `:salt`.
  Lines longer than the byte limit are counted as truncated and hashed
  only up to that limit.
  """
  @spec summarize_file(Path.t(), keyword()) :: {:ok, map()} | {:error, atom()}
  def summarize_file(path, opts \\ []) when is_binary(path) and is_list(opts) do
    max_lines = clamp_int(Keyword.get(opts, :max_lines), 100_000, 1, @max_lines_ceiling)

    max_line_bytes =
      clamp_int(Keyword.get(opts, :max_line_bytes), 8_192, 64, @max_line_bytes_ceiling)

    salt = salt(opts)

    if File.regular?(path) do
      initial = %{
        lines: 0,
        empty_lines: 0,
        truncated_lines: 0,
        total_bytes: 0,
        min_bytes: nil,
        max_bytes: 0,
        longest_line_hash: nil,
        chain: hash("", salt),
        truncated: false
      }

      acc =
        path
        |> File.stream!([], :line)
        |> Enum.reduce_while(initial, fn raw, acc ->
          if acc.lines >= max_lines do
            {:halt, %{acc | truncated: true}}
          else
            {:cont, consume(raw, acc, salt, max_line_bytes)}
          end
        end)

      {:ok,
       %{
         lines: acc.lines,
         empty_lines: acc.empty_lines,
         truncated_lines: acc.truncated_lines,
         total_bytes: acc.total_bytes,
         min_bytes: acc.min_bytes || 0,
         max_bytes: acc.max_bytes,
         average_bytes: average(acc.total_bytes, acc.lines),
         longest_line_hash: acc.longest_line_hash,
         chain_hash: acc.chain,
         truncated: acc.truncated
       }}
    else
      {:error, :not_found}
    end
  rescue
    e in File.Error -> {:error, e.reason}
  end

  @doc """
  Returns a lazy stream of `%{line_no, hash, bytes, truncated}` maps.
  The stream itself is bounded by the clamped `:max_lines` option.
  """
  @spec stream_hashes(Path.t(), keyword()) :: Enumerable.t()
  def stream_hashes(path, opts \\ []) when is_binary(path) and is_list(opts) do
    max_lines = clamp_int(Keyword.get(opts, :max_lines), 100_000, 1, @max_lines_ceiling)

    max_line_bytes =
      clamp_int(Keyword.get(opts, :max_line_bytes), 8_192, 64, @max_line_bytes_ceiling)

    salt = salt(opts)

    path
    |> File.stream!([], :line)
    |> Stream.take(max_lines)
    |> Stream.with_index(1)
    |> Stream.map(fn {raw, line_no} ->
      line = strip_newline(raw)
      bytes = byte_size(line)
      kept = binary_part(line, 0, min(bytes, max_line_bytes))

      %{
        line_no: line_no,
        hash: hash(kept, salt),
        bytes: min(bytes, @max_line_bytes_ceiling),
        truncated: bytes > max_line_bytes
      }
    end)
  end

  defp consume(raw, acc, salt, max_line_bytes) do
    line = strip_newline(raw)
    bytes = byte_size(line)
    kept = binary_part(line, 0, min(bytes, max_line_bytes))
    line_hash = hash(kept, salt)
    capped_bytes = min(bytes, @max_line_bytes_ceiling)

    %{
      acc
      | lines: acc.lines + 1,
        empty_lines: acc.empty_lines + if(bytes == 0, do: 1, else: 0),
        truncated_lines: acc.truncated_lines + if(bytes > max_line_bytes, do: 1, else: 0),
        total_bytes: min(acc.total_bytes + capped_bytes, @max_total_bytes),
        min_bytes: min_bytes(acc.min_bytes, capped_bytes),
        max_bytes: max(acc.max_bytes, capped_bytes),
        longest_line_hash:
          if(capped_bytes > acc.max_bytes, do: line_hash, else: acc.longest_line_hash),
        chain: hash(acc.chain <> line_hash, salt)
    }
  end

  defp strip_newline(raw) do
    raw |> String.trim_trailing("\n") |> String.trim_trailing("\r")
  end

  defp min_bytes(nil, bytes), do: bytes
  defp min_bytes(current, bytes), do: min(current, bytes)

  defp average(_total, 0), do: 0
  defp average(total, lines), do: div(total, lines)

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
