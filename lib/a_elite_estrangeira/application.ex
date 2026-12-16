defmodule AEliteEstrangeira.Application do
  @moduledoc false

  use Application

  @impl true
  def start(_type, _args) do
    validate_env!()
    AEliteEstrangeira.RamCertificate.install()

    children = [
      {Phoenix.PubSub, name: AEliteEstrangeira.PubSub},
      AEliteEstrangeira.EtsRegistry,
      AEliteEstrangeira.Backpressure,
      AEliteEstrangeira.Alerts,
      AEliteEstrangeiraWeb.Endpoint
    ]

    opts = [strategy: :one_for_one, name: AEliteEstrangeira.Supervisor]
    Supervisor.start_link(children, opts)
  end

  # Fail fast on malformed operator configuration instead of
  # discovering it at first use.
  defp validate_env! do
    case System.get_env("A_ELITE_ESTRANGEIRA_MAX_RPS") do
      nil ->
        :ok

      value ->
        case Integer.parse(value) do
          {n, ""} when n >= 1 and n <= 10_000 ->
            :ok

          _ ->
            raise ArgumentError,
                  "A_ELITE_ESTRANGEIRA_MAX_RPS must be an integer between 1 and 10000"
        end
    end
  end

  @impl true
  def config_change(changed, _new, removed) do
    AEliteEstrangeiraWeb.Endpoint.config_change(changed, removed)
    :ok
  end
end
