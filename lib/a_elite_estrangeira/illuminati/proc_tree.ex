defmodule AEliteEstrangeira.Illuminati.ProcTree do
  @moduledoc """
  Bounded process-tree reconstruction from pid/ppid records.

  Process names appear only as salted SHA-256 hashes. Traversal is
  iterative with a closed depth ceiling, so cycles cannot loop forever.
  """

  @max_nodes_ceiling 50_000
  @max_depth_ceiling 128
  @max_output_ceiling 10_000
  @max_pid 4_194_304

  @doc """
  Builds a tree summary from an enumerable of maps with `:pid`, `:ppid`,
  and `:name` keys (atom or string keys).

  Options: `:max_nodes`, `:max_depth`, `:max_output`, `:salt` — all clamped.
  The first record for a pid wins; later duplicates are counted.
  """
  @spec build(Enumerable.t(), keyword()) :: map()
  def build(processes, opts \\ []) when is_list(opts) do
    max_nodes = clamp_int(Keyword.get(opts, :max_nodes), 10_000, 1, @max_nodes_ceiling)
    max_depth = clamp_int(Keyword.get(opts, :max_depth), 64, 1, @max_depth_ceiling)
    max_output = clamp_int(Keyword.get(opts, :max_output), 1_000, 1, @max_output_ceiling)
    salt = salt(opts)

    {nodes, scanned, invalid, duplicates, truncated} =
      Enum.reduce_while(processes, {%{}, 0, 0, 0, false}, fn proc,
                                                             {nodes, scanned, invalid, dup, _} ->
        cond do
          scanned >= max_nodes ->
            {:halt, {nodes, scanned, invalid, dup, true}}

          true ->
            case normalize(proc, salt) do
              {:ok, node} ->
                if Map.has_key?(nodes, node.pid) do
                  {:cont, {nodes, scanned + 1, invalid, dup + 1, false}}
                else
                  {:cont, {Map.put(nodes, node.pid, node), scanned + 1, invalid, dup, false}}
                end

              :error ->
                {:cont, {nodes, scanned + 1, invalid + 1, dup, false}}
            end
        end
      end)

    children =
      Enum.reduce(nodes, %{}, fn {_pid, node}, acc ->
        if node.ppid != 0 and Map.has_key?(nodes, node.ppid) do
          Map.update(acc, node.ppid, [node.pid], &[node.pid | &1])
        else
          acc
        end
      end)

    roots =
      nodes
      |> Map.values()
      |> Enum.filter(fn node -> node.ppid == 0 or not Map.has_key?(nodes, node.ppid) end)
      |> Enum.map(& &1.pid)
      |> Enum.sort()

    orphans =
      Enum.count(nodes, fn {_pid, node} ->
        node.ppid != 0 and not Map.has_key?(nodes, node.ppid)
      end)

    {depths, cycle_nodes} = compute_depths(roots, children, nodes, max_depth)

    node_list =
      nodes
      |> Map.values()
      |> Enum.sort_by(& &1.pid)
      |> Enum.map(fn node ->
        %{
          pid: node.pid,
          ppid: node.ppid,
          name_hash: node.name_hash,
          depth: Map.get(depths, node.pid),
          child_count: length(Map.get(children, node.pid, [])),
          orphan: node.ppid != 0 and not Map.has_key?(nodes, node.ppid)
        }
      end)

    %{
      scanned: scanned,
      nodes: map_size(nodes),
      invalid: invalid,
      duplicates: duplicates,
      truncated: truncated,
      roots: length(roots),
      orphans: orphans,
      leaves: Enum.count(nodes, fn {pid, _} -> Map.get(children, pid, []) == [] end),
      max_depth_observed: depths |> Map.values() |> Enum.max(fn -> 0 end),
      depth_capped: Enum.count(depths, fn {_pid, depth} -> depth >= max_depth end),
      cycle_or_unreached_nodes: cycle_nodes,
      distinct_name_hashes:
        nodes
        |> Map.values()
        |> Enum.map(& &1.name_hash)
        |> Enum.reject(&is_nil/1)
        |> Enum.uniq()
        |> length(),
      nodes_truncated: length(node_list) > max_output,
      node_list: Enum.take(node_list, max_output)
    }
  end

  @doc """
  Streams a CSV file of `pid,ppid,name` lines into `build/2`.
  """
  @spec summarize_file(Path.t(), keyword()) :: {:ok, map()} | {:error, atom()}
  def summarize_file(path, opts \\ []) when is_binary(path) and is_list(opts) do
    max_nodes = clamp_int(Keyword.get(opts, :max_nodes), 10_000, 1, @max_nodes_ceiling)

    if File.regular?(path) do
      processes =
        path
        |> File.stream!([], :line)
        |> Stream.take(max_nodes + 1)
        |> Stream.map(&parse_csv_line/1)

      {:ok, build(processes, opts)}
    else
      {:error, :not_found}
    end
  rescue
    e in File.Error -> {:error, e.reason}
  end

  defp parse_csv_line(line) do
    case line |> String.trim() |> String.split(",", parts: 3) do
      [pid, ppid, name] ->
        with {pid_value, ""} <- Integer.parse(pid),
             {ppid_value, ""} <- Integer.parse(ppid) do
          %{pid: pid_value, ppid: ppid_value, name: name}
        else
          _ -> %{}
        end

      _ ->
        %{}
    end
  end

  defp normalize(proc, salt) when is_map(proc) do
    pid = Map.get(proc, :pid) || Map.get(proc, "pid")
    ppid = Map.get(proc, :ppid) || Map.get(proc, "ppid") || 0
    name = Map.get(proc, :name) || Map.get(proc, "name")

    if is_integer(pid) and pid > 0 and pid <= @max_pid and is_integer(ppid) and ppid >= 0 and
         ppid <= @max_pid do
      {:ok,
       %{
         pid: pid,
         ppid: ppid,
         name_hash: if(is_binary(name) and name != "", do: hash(name, salt), else: nil)
       }}
    else
      :error
    end
  end

  defp normalize(_proc, _salt), do: :error

  # Iterative DFS from roots; anything unreached sits on or below a cycle.
  defp compute_depths(roots, children, nodes, max_depth) do
    stack = Enum.map(roots, &{&1, 0})
    depths = walk(stack, children, %{}, max_depth)
    {depths, map_size(nodes) - map_size(depths)}
  end

  defp walk([], _children, depths, _max_depth), do: depths

  defp walk([{pid, depth} | rest], children, depths, max_depth) do
    if Map.has_key?(depths, pid) do
      walk(rest, children, depths, max_depth)
    else
      depths = Map.put(depths, pid, depth)

      next =
        if depth >= max_depth do
          rest
        else
          Enum.map(Map.get(children, pid, []), &{&1, depth + 1}) ++ rest
        end

      walk(next, children, depths, max_depth)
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
end
