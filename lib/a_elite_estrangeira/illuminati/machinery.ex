defmodule AEliteEstrangeira.Illuminati.Machinery do
  @moduledoc """
  Bounded state-machine transition auditing.

  State names are reported only as salted SHA-256 hashes, with counts of
  valid and invalid transitions against an allowed-transition map.
  """

  @max_steps_ceiling 1_000_000
  @max_states 4_096
  @max_transitions_tracked 16_384

  @doc """
  Audits an enumerable of transitions (`{from, to}` tuples or maps with
  `:from`/`:to`) against `allowed`, a map of state => list of next states.

  Options: `:max_steps` (1..#{@max_steps_ceiling}) and `:salt`.
  """
  @spec run(Enumerable.t(), map(), keyword()) :: map()
  def run(transitions, allowed, opts \\ [])
      when is_map(allowed) and is_list(opts) do
    max_steps = clamp_int(Keyword.get(opts, :max_steps), 100_000, 1, @max_steps_ceiling)
    salt = salt(opts)
    allowed = normalize_allowed(allowed)

    initial = %{
      steps: 0,
      valid: 0,
      invalid: 0,
      malformed: 0,
      discontinuities: 0,
      last_to: nil,
      visited: MapSet.new(),
      visited_overflow: 0,
      by_transition_hash: %{},
      transitions_overflow: 0,
      truncated: false
    }

    acc =
      Enum.reduce_while(transitions, initial, fn transition, acc ->
        if acc.steps + acc.malformed >= max_steps do
          {:halt, %{acc | truncated: true}}
        else
          {:cont, consume(transition, allowed, acc, salt)}
        end
      end)

    %{
      steps: acc.steps,
      valid: acc.valid,
      invalid: acc.invalid,
      malformed: acc.malformed,
      discontinuities: acc.discontinuities,
      integrity_percent: percent(acc.valid, acc.steps),
      distinct_state_hashes: MapSet.size(acc.visited),
      visited_overflow: acc.visited_overflow,
      by_transition_hash: acc.by_transition_hash,
      transitions_overflow: acc.transitions_overflow,
      final_state_hash: hash_or_nil(acc.last_to, salt),
      truncated: acc.truncated
    }
  end

  @doc """
  Audits a sequence of states by checking each consecutive pair.
  Options are the same as `run/3`.
  """
  @spec validate_sequence(Enumerable.t(), map(), keyword()) :: map()
  def validate_sequence(states, allowed, opts \\ [])
      when is_map(allowed) and is_list(opts) do
    max_steps = clamp_int(Keyword.get(opts, :max_steps), 100_000, 1, @max_steps_ceiling)

    transitions =
      states
      |> Stream.take(max_steps + 2)
      |> Stream.chunk_every(2, 1, :discard)
      |> Stream.map(fn [from, to] -> {from, to} end)

    run(transitions, allowed, opts)
  end

  @doc """
  Streams a file of `from,to` or `from->to` lines into `run/3`.
  The allowed-transition map is passed as the second argument.
  """
  @spec summarize_file(Path.t(), map(), keyword()) :: {:ok, map()} | {:error, atom()}
  def summarize_file(path, allowed, opts \\ [])
      when is_binary(path) and is_map(allowed) and is_list(opts) do
    max_steps = clamp_int(Keyword.get(opts, :max_steps), 100_000, 1, @max_steps_ceiling)

    if File.regular?(path) do
      transitions =
        path
        |> File.stream!([], :line)
        |> Stream.take(max_steps + 1)
        |> Stream.map(&parse_line/1)

      {:ok, run(transitions, allowed, opts)}
    else
      {:error, :not_found}
    end
  rescue
    e in File.Error -> {:error, e.reason}
  end

  defp parse_line(line) do
    text = String.trim(line)

    cond do
      String.contains?(text, "->") ->
        case String.split(text, "->", parts: 2) do
          [from, to] -> {String.trim(from), String.trim(to)}
          _ -> :malformed
        end

      String.contains?(text, ",") ->
        case String.split(text, ",", parts: 2) do
          [from, to] -> {String.trim(from), String.trim(to)}
          _ -> :malformed
        end

      true ->
        :malformed
    end
  end

  defp consume(transition, allowed, acc, salt) do
    case normalize_transition(transition) do
      {:ok, from, to} ->
        valid? = to in Map.get(allowed, from, [])
        discontinuity? = acc.last_to != nil and acc.last_to != from
        transition_hash = hash(from <> "->" <> to, salt)

        {by_transition, overflow} =
          cond do
            Map.has_key?(acc.by_transition_hash, transition_hash) ->
              {Map.update!(acc.by_transition_hash, transition_hash, &(&1 + 1)), 0}

            map_size(acc.by_transition_hash) >= @max_transitions_tracked ->
              {acc.by_transition_hash, 1}

            true ->
              {Map.put(acc.by_transition_hash, transition_hash, 1), 0}
          end

        {visited, visited_overflow} =
          Enum.reduce([from, to], {acc.visited, acc.visited_overflow}, fn state, {set, over} ->
            hashed = hash(state, salt)

            cond do
              MapSet.member?(set, hashed) -> {set, over}
              MapSet.size(set) >= @max_states -> {set, over + 1}
              true -> {MapSet.put(set, hashed), over}
            end
          end)

        %{
          acc
          | steps: acc.steps + 1,
            valid: acc.valid + if(valid?, do: 1, else: 0),
            invalid: acc.invalid + if(valid?, do: 0, else: 1),
            discontinuities: acc.discontinuities + if(discontinuity?, do: 1, else: 0),
            last_to: to,
            visited: visited,
            visited_overflow: visited_overflow,
            by_transition_hash: by_transition,
            transitions_overflow: acc.transitions_overflow + overflow
        }

      :error ->
        %{acc | malformed: acc.malformed + 1}
    end
  end

  defp normalize_transition({from, to}) when is_binary(from) and is_binary(to) do
    if from != "" and to != "", do: {:ok, from, to}, else: :error
  end

  defp normalize_transition(%{} = map) do
    from = Map.get(map, :from) || Map.get(map, "from")
    to = Map.get(map, :to) || Map.get(map, "to")
    normalize_transition({from, to})
  end

  defp normalize_transition(_other), do: :error

  defp normalize_allowed(allowed) do
    allowed
    |> Enum.take(@max_states)
    |> Map.new(fn {state, next_states} ->
      next =
        if is_list(next_states) do
          next_states |> Enum.filter(&is_binary/1) |> Enum.take(@max_states)
        else
          []
        end

      {to_string(state), next}
    end)
  end

  defp percent(_valid, 0), do: 100
  defp percent(valid, steps), do: div(valid * 100, steps)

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
