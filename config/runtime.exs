import Config

if System.get_env("PHX_SERVER") do
  config :a_elite_estrangeira, AEliteEstrangeiraWeb.Endpoint, server: true
end

port_env = System.get_env("PORT", "4000")

port =
  case Integer.parse(port_env) do
    {port, ""} -> port
    _ -> raise "environment variable PORT must be an integer, got: #{inspect(port_env)}"
  end

config :a_elite_estrangeira, AEliteEstrangeiraWeb.Endpoint,
  http: [ip: {127, 0, 0, 1}, port: port],
  secret_key_base:
    System.get_env("SECRET_KEY_BASE") ||
      Base.encode64(:crypto.strong_rand_bytes(64))

if config_env() == :dev do
  config :a_elite_estrangeira, AEliteEstrangeiraWeb.Endpoint,
    live_reload: [
      web_console_logger: true,
      patterns: [
        ~r"priv/static/(?!uploads/).*\.(js|css|png|jpeg|jpg|gif|svg)$"E,
        ~r"priv/gettext/.*\.po$"E,
        ~r"lib/a_elite_estrangeira_web/router\.ex$"E,
        ~r"lib/a_elite_estrangeira_web/(controllers|components)/.*\.(ex|heex)$"E
      ]
    ]
end

if config_env() == :prod do
  config :a_elite_estrangeira, AEliteEstrangeiraWeb.Endpoint,
    url: [host: "localhost", port: 666, scheme: "https"],
    check_origin: ["https://localhost:666", "https://127.0.0.1:666"],
    https: [
      ip: {127, 0, 0, 1},
      port: 666,
      thousand_island_options: [
        transport_options: [versions: [:"tlsv1.2", :"tlsv1.3"]]
      ]
    ]
end

if database_url = System.get_env("DATABASE_URL") do
  config :a_elite_estrangeira, AEliteEstrangeira.Repo, url: database_url
end
