defmodule AEliteEstrangeira.Illuminati.Event do
  @moduledoc "Canonical event: time, source and message, timestamp in UTC."
  defstruct ts: nil, source: nil, process: nil, pid: nil, severity: nil, fields: %{}, drop_reason: nil

  def normalize_ts(value) when is_integer(value) do
    value |> DateTime.from_unix!() |> DateTime.to_iso8601()
  end

  def normalize_ts(value) when is_binary(value) do
    case DateTime.from_iso8601(value) do
      {:ok, dt, _} -> dt |> DateTime.shift_zone!("Etc/UTC") |> DateTime.to_iso8601()
      _ -> nil
    end
  end

  def normalize_ts(_), do: nil
end

defmodule AEliteEstrangeira.Illuminati.LogPipeline do
  @moduledoc "Ingest, parse and filter with counted drop reasons."
  alias AEliteEstrangeira.Illuminati.Event

  def run(lines, opts \\ []) do
    drop = Keyword.get(opts, :drop, [])
    Enum.reduce(lines, %{kept: [], dropped: %{}}, fn line, acc ->
      cond do
        String.trim(line) == "" -> drop(acc, :empty)
        Enum.any?(drop, &String.contains?(line, &1)) -> drop(acc, :rule)
        true -> %{acc | kept: [%Event{fields: %{"line_hash" => hash(line)}} | acc.kept]}
      end
    end)
    |> Map.update!(:kept, &Enum.reverse/1)
  end

  defp drop(acc, reason), do: %{acc | dropped: Map.update(acc.dropped, reason, 1, &(&1 + 1))}
  defp hash(v), do: :crypto.hash(:sha256, v) |> Base.encode16(case: :lower) |> binary_part(0, 16)
end

defmodule AEliteEstrangeira.Illuminati.Multiline do
  @moduledoc "Join continuation lines into one event, constant memory."
  @start ~r/^\d{4}-\d{2}-\d{2}[T ]/

  def join(lines) do
    lines
    |> Enum.reduce([], fn line, acc ->
      cond do
        Regex.match?(@start, line) -> [line | acc]
        acc == [] -> [line]
        true -> [hd(acc) <> "\n" <> line | tl(acc)]
      end
    end)
    |> Enum.reverse()
  end
end

defmodule AEliteEstrangeira.Illuminati.Dedupe do
  @moduledoc "Collapse consecutive repeats with a counter."
  def collapse(lines) do
    lines
    |> Enum.reduce([], fn line, acc ->
      case acc do
        [%{line_hash: h, repeat_count: n} | rest] ->
          if h == hash(line), do: [%{line_hash: h, repeat_count: n + 1} | rest], else: [%{line_hash: hash(line), repeat_count: 1} | acc]
        [] -> [%{line_hash: hash(line), repeat_count: 1}]
      end
    end)
    |> Enum.reverse()
  end

  defp hash(v), do: :crypto.hash(:sha256, v) |> Base.encode16(case: :lower) |> binary_part(0, 16)
end

defmodule AEliteEstrangeira.Illuminati.Enrich do
  @moduledoc "Passive local enrichment: IP class and syslog priority."
  def classify_ip(ip) do
    case String.split(ip, ".") |> Enum.map(&Integer.parse/1) do
      [{127, _}, _, _, _] -> :loopback
      [{10, _}, _, _, _] -> :private
      [{172, _}, {b, _}, _, _] when b in 16..31 -> :private
      [{192, _}, {168, _}, _, _] -> :private
      [{_, _}, _, _, _] -> :public
      _ -> :unknown
    end
  end

  def parse_syslog_pri("<" <> rest) do
    case Integer.parse(rest) do
      {pri, ">" <> _} -> %{facility: div(pri, 8), severity: rem(pri, 8)}
      _ -> nil
    end
  end
  def parse_syslog_pri(_), do: nil

  def registered_part(domain) do
    domain |> String.split(".") |> Enum.take(-2) |> Enum.join(".")
  end
end

defmodule AEliteEstrangeira.Illuminati.FrequencyScore do
  @moduledoc "Character frequency score; lower means more random."
  @common ~w(th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur)

  def score(value) when is_binary(value) do
    chars = value |> String.downcase() |> String.replace(~r/[^a-z]/, "")
    bigrams = for <<a, b <- chars>>, do: <<a, b>>
    if bigrams == [], do: 0.0, else: Enum.count(bigrams, &(&1 in @common)) / length(bigrams) * 35
  end
end

defmodule AEliteEstrangeira.Illuminati.Aggregate do
  @moduledoc "Streaming aggregation, top keys and long tail by hash and count."
  def window_counts(events, key_fun, window_sec) do
    Enum.reduce(events, %{}, fn e, acc ->
      key = {key_fun.(e), div(e.ts, window_sec) * window_sec}
      Map.update(acc, key, 1, &(&1 + 1))
    end)
  end

  def top_keys(events, key_fun, n) do
    events |> Enum.frequencies_by(key_fun) |> Enum.sort_by(fn {_, c} -> -c end) |> Enum.take(n)
  end

  def long_tail(events, key_fun, max_count \\ 1) do
    events |> Enum.frequencies_by(key_fun) |> Enum.filter(fn {_, c} -> c <= max_count end)
  end

  def repetition(timestamps, x, y_seconds) do
    sorted = Enum.sort(timestamps)
    triggered =
      Enum.any?(Enum.with_index(sorted), fn {ts, i} ->
        Enum.count(sorted, fn t -> t >= ts and t <= ts + y_seconds end) >= x and i >= 0
      end)
    %{triggered: triggered, count: length(sorted), window: y_seconds}
  end
end

defmodule AEliteEstrangeira.Illuminati.SpillQueue do
  @moduledoc "Store and forward queue with atomic writes, drained in order."
  def enqueue(dir, payload) do
    File.mkdir_p!(dir)
    name = "#{System.system_time(:millisecond)}-#{:erlang.unique_integer([:positive])}.json"
    tmp = Path.join(dir, name <> ".tmp")
    File.write!(tmp, payload)
    File.rename!(tmp, Path.join(dir, name))
    {:ok, name}
  end

  def drain(dir, fun) do
    dir |> File.ls!() |> Enum.sort() |> Enum.reject(&String.ends_with?(&1, ".tmp"))
    |> Enum.map(fn name ->
      path = Path.join(dir, name)
      result = fun.(File.read!(path))
      File.rm!(path)
      result
    end)
  end
end
