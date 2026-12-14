import Config

config :a_elite_estrangeira, AEliteEstrangeiraWeb.Endpoint,
  http: [ip: {127, 0, 0, 1}],
  https: [
    ip: {127, 0, 0, 1},
    port: 666,
    certfile: "priv/cert/selfsigned.pem",
    keyfile: "priv/cert/selfsigned_key.pem",
    thousand_island_options: [
      transport_options: [versions: [:"tlsv1.2", :"tlsv1.3"]]
    ]
  ],
  url: [host: "localhost", port: 666, scheme: "https"],
  check_origin: ["https://localhost:666", "https://127.0.0.1:666"],
  code_reloader: true,
  debug_errors: false,
  secret_key_base:
    System.get_env("SECRET_KEY_BASE") ||
      Base.encode64(:crypto.strong_rand_bytes(64)),
  watchers: [
    esbuild: {Esbuild, :install_and_run, [:a_elite_estrangeira, ~w(--watch)]},
    tailwind: {Tailwind, :install_and_run, [:a_elite_estrangeira, ~w(--watch)]}
  ]

config :a_elite_estrangeira, dev_routes: true

config :logger, :default_formatter, format: "[$level] $message\n"

config :phoenix,
  stacktrace_depth: 20,
  plug_init_mode: :runtime

config :phoenix_live_view,
  debug_heex_annotations: false,
  debug_attributes: false,
  enable_expensive_runtime_checks: true
