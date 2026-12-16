defmodule AEliteEstrangeira.Illuminati.Persist do
  @moduledoc """
  Classification of autostart / persistence indicators by structural shape.

  The indicator itself is never returned: output is a category, a clamped
  score, a byte count, and a salted SHA-256 hash.
  """

  @max_bytes_ceiling 8_192
  @max_lines_ceiling 100_000

  # Ordered by specificity; the first match is the primary category.
  @rules [
    {:wmi_subscription, 30,
     ["__eventfilter", "__eventconsumer", "filtertoconsumerbinding", "root\\subscription"]},
    {:run_key, 25, ["currentversion\\run", "currentversion/run", "\\runonce", "/runonce"]},
    {:scheduled_task, 20,
     ["schtasks", "\\system32\\tasks\\", "schedule\\taskcache", "/etc/cron", "crontab"]},
    {:service, 20,
     ["currentcontrolset\\services", "\\services\\", "systemctl enable", ".service"]},
    {:startup_folder, 20, ["start menu\\programs\\startup", "\\startup\\", "/autostart/"]},
    {:launch_agent, 20, ["launchagents", "launchdaemons"]},
    {:shell_profile, 15,
     [
       ".bashrc",
       ".zshrc",
       ".bash_profile",
       ".profile",
       "powershell\\profile",
       "microsoft.powershell_profile"
     ]},
    {:browser_extension, 15, ["\\extensions\\", "/extensions/", "native-messaging-hosts"]},
    {:cron, 15, ["cron.d", "cron.daily", "cron.hourly", "cron.weekly", "cron.monthly"]},
    {:systemd_unit, 15, ["/etc/systemd/", "/usr/lib/systemd/", ".timer", ".socket"]}
  ]

  @doc """
  Classifies one indicator string (path, key, or command fragment).

  Options: `:max_bytes` (64..#{@max_bytes_ceiling}) bounds inspection,
  and `:salt`.
  """
  @spec classify(String.t(), keyword()) :: map()
  def classify(indicator, opts \\ []) when is_binary(indicator) and is_list(opts) do
    max_bytes = clamp_int(Keyword.get(opts, :max_bytes), 4_096, 64, @max_bytes_ceiling)
    salt = salt(opts)
    bytes = byte_size(indicator)
    kept = binary_part(indicator, 0, min(bytes, max_bytes))
    lower = String.downcase(kept)

    matches =
      Enum.filter(@rules, fn {_category, _weight, needles} ->
        Enum.any?(needles, &String.contains?(lower, &1))
      end)

    categories = Enum.map(matches, fn {category, _weight, _needles} -> category end)

    score =
      matches
      |> Enum.map(fn {_category, weight, _needles} -> weight end)
      |> Enum.sum()
      |> Kernel.+(
        if String.contains?(lower, ["\\temp\\", "/tmp/", "appdata", "%temp%"]), do: 10, else: 0
      )
      |> max(0)
      |> min(100)

    %{
      category: List.first(categories) || :unknown,
      categories: categories,
      matched: categories != [],
      score: score,
      hash: hash(kept, salt),
      bytes: min(bytes, @max_bytes_ceiling),
      truncated: bytes > max_bytes
    }
  end

  @doc """
  Streams a file of one indicator per line and returns counts by primary
  category. Options: `:max_lines` (1..#{@max_lines_ceiling}) plus
  `classify/2` options.
  """
  @spec summarize_file(Path.t(), keyword()) :: {:ok, map()} | {:error, atom()}
  def summarize_file(path, opts \\ []) when is_binary(path) and is_list(opts) do
    max_lines = clamp_int(Keyword.get(opts, :max_lines), 10_000, 1, @max_lines_ceiling)

    if File.regular?(path) do
      initial = %{
        lines: 0,
        empty_lines: 0,
        matched: 0,
        unknown: 0,
        max_score: 0,
        by_category: %{},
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
            result = classify(line, opts)

            {:cont,
             %{
               acc
               | lines: acc.lines + 1,
                 empty_lines: acc.empty_lines + if(line == "", do: 1, else: 0),
                 matched: acc.matched + if(result.matched, do: 1, else: 0),
                 unknown: acc.unknown + if(result.matched, do: 0, else: 1),
                 max_score: max(acc.max_score, result.score),
                 by_category: Map.update(acc.by_category, result.category, 1, &(&1 + 1))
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
