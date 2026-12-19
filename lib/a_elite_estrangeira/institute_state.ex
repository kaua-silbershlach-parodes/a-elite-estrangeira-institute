defmodule AEliteEstrangeira.InstituteState do
  @moduledoc false

  use Agent

  def start_link(_opts) do
    Agent.start_link(fn -> %{} end, name: __MODULE__)
  end

  def get do
    __MODULE__
    |> Agent.get(& &1)
    |> Enum.reject(fn {_key, value} -> value in [nil, "", false] end)
    |> Map.new()
  end

  def put(values) when is_map(values) do
    Agent.update(__MODULE__, &Map.merge(&1, values))
  end
end
