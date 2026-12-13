defmodule AEliteEstrangeira.Pipeline.MatrixProducer do
  @moduledoc """
  GenStage producer that continuously and asynchronously scans the
  directories of the 17 matrices (source_1 to source_17).
  Dispatches tasks on demand (demand-driven).
  """
  use GenStage
  require Logger

  def start_link(opts) do
    GenStage.start_link(__MODULE__, opts, name: __MODULE__)
  end

  @impl true
  def init(_opts) do
    Logger.info("[PRODUCER] Matrix scanner for the 17 matrices started.")
    {:producer, []}
  end

  @doc """
  Enqueues a new matrix directory to be processed by the pipeline.
  """
  def enqueue_matrix_folder(folder_path) do
    GenStage.cast(__MODULE__, {:enqueue, folder_path})
  end

  @impl true
  def handle_cast({:enqueue, folder_path}, queue) do
    files = scan_matrix_sources(folder_path)
    Logger.info("[PRODUCER] #{length(files)} files added to the ingestion queue.")
    {:noreply, [], queue ++ files}
  end

  @impl true
  def handle_demand(demand, queue) when demand > 0 do
    {to_dispatch, remaining} = Enum.split(queue, demand)
    {:noreply, to_dispatch, remaining}
  end

  defp scan_matrix_sources(root_path) do
    if File.dir?(root_path) do
      Path.wildcard("#{root_path}/**/*")
      |> Enum.filter(&File.regular?/1)
    else
      []
    end
  end
end
