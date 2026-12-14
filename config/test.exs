import Config

config :a_elite_estrangeira, AEliteEstrangeiraWeb.Endpoint,
  http: [ip: {127, 0, 0, 1}, port: 4002],
  secret_key_base:
    System.get_env("SECRET_KEY_BASE") ||
      Base.encode64(:crypto.strong_rand_bytes(64)),
  server: false

config :a_elite_estrangeira, dev_routes: true

config :logger, level: :warning

config :phoenix_live_view,
  enable_expensive_runtime_checks: true

config :phoenix,
  plug_init_mode: :runtime,
  sort_verified_routes_query_params: true
