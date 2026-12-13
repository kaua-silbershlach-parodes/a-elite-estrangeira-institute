defmodule AEliteEstrangeira.Application do
  @moduledoc """
  Main supervision tree of the BEAM VM.
  Starts the Ecto repository, the PubSub layer, the Phoenix endpoint
  and the backpressure pipeline (GenStage) that feeds native Rustler
  processing for the 17 matrices.
  """
  use Application
  require Logger

  @impl true
  def start(_type, _args) do
    children = [
      # 1. Ecto repository / database
      AEliteEstrangeira.Repo,

      # 2. PubSub for real-time alert delivery in LiveView
      {Phoenix.PubSub, name: AEliteEstrangeira.PubSub},

      # 3. Phoenix endpoint (web server and websockets)
      AEliteEstrangeiraWeb.Endpoint,

      # 4. GenStage producer pipeline (scanner of the 17 matrices)
      {AEliteEstrangeira.Pipeline.MatrixProducer,
       name: AEliteEstrangeira.Pipeline.MatrixProducer},

      # 5. GenStage consumer pool (backpressure for Rustler NIFs)
      {AEliteEstrangeira.Pipeline.MatrixConsumer,
       name: AEliteEstrangeira.Pipeline.MatrixConsumer}
    ]

    opts = [strategy: :one_for_one, name: AEliteEstrangeira.Supervisor]
    Logger.info("[INSTITUTE ENGINE] Supervision tree started successfully on the BEAM VM.")
    Supervisor.start_link(children, opts)
  end

  @impl true
  def config_change(changed, _new, removed) do
    AEliteEstrangeiraWeb.Endpoint.config_change(changed, removed)
    :ok
  end
end
