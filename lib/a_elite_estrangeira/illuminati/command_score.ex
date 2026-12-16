defmodule AEliteEstrangeira.Illuminati.CommandScore do
  @moduledoc """
  Heuristic scoring of a command line by structural features only.

  The command itself is never returned: output is a clamped score, a band,
  feature counts, and a salted SHA-256 hash.
  """

  @max_bytes_ceiling 8_192
  @max_lines_ceiling 100_000
  @max_tokens 512

  @download_words ~w(curl wget downloadstring downloadfile invoke-webrequest bitsadmin certutil)
  @execution_words ~w(invoke-expression iex start-process rundll32 regsvr32 mshta wscript cscript)
  @persistence_words ~w(schtasks sc.exe reg.exe add startup runonce)
  @script_extensions ~w(.ps1 .vbs .js .jse .bat .cmd .hta .scr .jar)

  @doc """
  Scores one command line.

  Options: `:max_bytes` (64..#{@max_bytes_ceiling}) bounds how much of the
  input is inspected, and `:salt`.
  """
  @spec score(String.t(), keyword()) :: map()
  def score(command, opts \\ []) when is_binary(command) and is_list(opts) do
    max_bytes = clamp_int(Keyword.get(opts, :max_bytes), 4_096, 64, @max_bytes_ceiling)
    salt = salt(opts)
    bytes = byte_size(command)
    kept = binary_part(command, 0, min(bytes, max_bytes))
    lower = String.downcase(kept)
    tokens = kept |> String.split(~r/\s+/, trim: true) |> Enum.take(@max_tokens)

    features = %{
      bytes: min(bytes, @max_bytes_ceiling),
      tokens: length(tokens),
      entropy: entropy(kept),
      encoded_blobs: Enum.count(tokens, &encoded_blob?/1),
      urls: count_matches(lower, ~r/https?:\/\//),
      ip_literals: count_matches(kept, ~r/\b\d{1,3}(\.\d{1,3}){3}\b/),
      shell_metachars: count_matches(kept, ~r/[|;&><`$]/),
      download_words: word_hits(lower, @download_words),
      execution_words: word_hits(lower, @execution_words),
      persistence_words: word_hits(lower, @persistence_words),
      script_extensions: word_hits(lower, @script_extensions),
      obfuscation_marks: count_matches(kept, ~r/[\^`%]/),
      temp_paths: word_hits(lower, ["\\temp\\", "/tmp/", "%temp%", "appdata"]),
      encoded_flags: word_hits(lower, ["-enc", "-encodedcommand", "frombase64string", "base64"])
    }

    points =
      min(features.encoded_blobs, 3) * 12 +
        min(features.urls, 2) * 10 +
        min(features.ip_literals, 2) * 8 +
        min(features.shell_metachars, 8) * 2 +
        min(features.download_words, 2) * 12 +
        min(features.execution_words, 2) * 12 +
        min(features.persistence_words, 2) * 8 +
        min(features.script_extensions, 2) * 5 +
        min(features.obfuscation_marks, 10) +
        min(features.temp_paths, 2) * 6 +
        min(features.encoded_flags, 2) * 14 +
        if(features.bytes > 500, do: 8, else: 0) +
        if(features.entropy >= 5.0, do: 6, else: 0)

    score = points |> max(0) |> min(100)

    %{
      score: score,
      band: band(score),
      hash: hash(kept, salt),
      truncated: bytes > max_bytes,
      features: features
    }
  end

  @doc """
  Streams a file of one command per line and returns band counts only.
  Options: `:max_lines` (1..#{@max_lines_ceiling}) plus `score/2` options.
  """
  @spec summarize_file(Path.t(), keyword()) :: {:ok, map()} | {:error, atom()}
  def summarize_file(path, opts \\ []) when is_binary(path) and is_list(opts) do
    max_lines = clamp_int(Keyword.get(opts, :max_lines), 10_000, 1, @max_lines_ceiling)

    if File.regular?(path) do
      initial = %{
        lines: 0,
        empty_lines: 0,
        total_score: 0,
        max_score: 0,
        by_band: %{low: 0, medium: 0, high: 0, critical: 0},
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
            result = score(line, opts)

            {:cont,
             %{
               acc
               | lines: acc.lines + 1,
                 empty_lines: acc.empty_lines + if(line == "", do: 1, else: 0),
                 total_score: acc.total_score + result.score,
                 max_score: max(acc.max_score, result.score),
                 by_band: Map.update!(acc.by_band, result.band, &(&1 + 1))
             }}
          end
        end)

      {:ok,
       %{
         lines: acc.lines,
         empty_lines: acc.empty_lines,
         average_score: if(acc.lines > 0, do: div(acc.total_score, acc.lines), else: 0),
         max_score: acc.max_score,
         by_band: acc.by_band,
         truncated: acc.truncated
       }}
    else
      {:error, :not_found}
    end
  rescue
    e in File.Error -> {:error, e.reason}
  end

  defp band(score) when score >= 75, do: :critical
  defp band(score) when score >= 50, do: :high
  defp band(score) when score >= 25, do: :medium
  defp band(_score), do: :low

  defp encoded_blob?(token) do
    byte_size(token) >= 40 and Regex.match?(~r/^[A-Za-z0-9+\/=_-]+$/, token)
  end

  defp count_matches(text, regex) do
    regex |> Regex.scan(text) |> length() |> min(1_000)
  end

  defp word_hits(lower, words) do
    Enum.count(words, &String.contains?(lower, &1))
  end

  defp entropy(""), do: 0.0

  defp entropy(text) do
    bytes = :binary.bin_to_list(text)
    total = length(bytes)

    value =
      bytes
      |> Enum.frequencies()
      |> Enum.reduce(0.0, fn {_byte, count}, acc ->
        p = count / total
        acc - p * :math.log2(p)
      end)

    Float.round(min(value, 8.0), 3)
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
