defmodule AEliteEstrangeiraInstituteBackend.Application do
  use Application

  @impl true
  def start(_type, _args) do
    port =
      case System.get_env("A_ELITE_ESTRANGEIRA_INSTITUTE_BACKEND_PORT") do
        nil -> 45_900
        value -> String.to_integer(value)
      end

    children = [
      {AEliteEstrangeiraInstituteBackend.HealthServer, port}
    ]

    opts = [strategy: :one_for_one, name: AEliteEstrangeiraInstituteBackend.Supervisor]
    Supervisor.start_link(children, opts)
  end
end
