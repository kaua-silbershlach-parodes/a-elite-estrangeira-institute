defmodule AEliteEstrangeira.Application do
  @moduledoc false

  use Application

  @secret_minimums %{
    "SECRET_KEY_BASE" => 64,
    "SESSION_SIGNING_SALT" => 32,
    "SESSION_ENCRYPTION_SALT" => 32,
    "SIEM_TOKEN" => 16
  }

  @impl true
  def start(_type, _args) do
    validate_env!()
    AEliteEstrangeira.RamCertificate.install()

    children = [
      {Phoenix.PubSub, name: AEliteEstrangeira.PubSub},
      AEliteEstrangeira.EtsRegistry,
      AEliteEstrangeira.Backpressure,
      AEliteEstrangeira.Alerts,
      AEliteEstrangeira.InstituteState,
      AEliteEstrangeiraWeb.Endpoint
    ]

    opts = [strategy: :one_for_one, name: AEliteEstrangeira.Supervisor]
    Supervisor.start_link(children, opts)
  end

  def validate_env! do
    validate_secrets!()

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

  defp validate_secrets! do
    Enum.each(@secret_minimums, fn {name, minimum} ->
      case System.get_env(name) do
        nil ->
          :ok

        value when byte_size(value) >= minimum ->
          :ok

        _value ->
          raise ArgumentError,
                "#{name} must be at least #{minimum} bytes when set"
      end
    end)

    signing = System.get_env("SESSION_SIGNING_SALT")
    encryption = System.get_env("SESSION_ENCRYPTION_SALT")

    if signing && encryption && signing == encryption do
      raise ArgumentError,
            "SESSION_SIGNING_SALT and SESSION_ENCRYPTION_SALT must differ"
    end

    :ok
  end

  @impl true
  def config_change(changed, _new, removed) do
    AEliteEstrangeiraWeb.Endpoint.config_change(changed, removed)
    :ok
  end
end
