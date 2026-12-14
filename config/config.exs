import Config

config :a_elite_estrangeira, AEliteEstrangeiraWeb.Endpoint,
  url: [host: "localhost"],
  adapter: Bandit.PhoenixAdapter,
  render_errors: [
    formats: [html: AEliteEstrangeiraWeb.ErrorHTML, json: AEliteEstrangeiraWeb.ErrorJSON],
    layout: false
  ],
  pubsub_server: AEliteEstrangeira.PubSub,
  live_view: [
    signing_salt:
      System.get_env("LIVE_VIEW_SIGNING_SALT") ||
        Base.encode64(:crypto.strong_rand_bytes(8))
  ]

config :a_elite_estrangeira,
  ecto_repos: [AEliteEstrangeira.Repo],
  island_mode: true

config :phoenix_live_view,
  root_tag_attribute: "phx-r"

node_path = [Path.expand("../deps", __DIR__), Mix.Project.build_path()]

config :esbuild,
  version: "0.25.4",
  a_elite_estrangeira: [
    args:
      ~w(
        js/app.js --bundle --target=es2022 --outdir=../priv/static/assets/js
        --external:/fonts/* --external:/images/* --alias:@=.
      ),
    cd: Path.expand("../assets", __DIR__),
    env: %{"NODE_PATH" => node_path}
  ]

config :tailwind,
  version: "4.3.3",
  a_elite_estrangeira: [
    args: ~w(
      --input=assets/css/app.css
      --output=priv/static/assets/css/app.css
    ),
    cd: Path.expand("..", __DIR__),
    env: %{"NODE_PATH" => node_path}
  ]

config :logger, :default_formatter,
  format: "$time $metadata[$level] $message\n",
  metadata: [:request_id]

config :phoenix, :json_library, Jason

import_config "#{config_env()}.exs"
