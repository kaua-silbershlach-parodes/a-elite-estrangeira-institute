defmodule AEliteEstrangeiraWeb.Endpoint do
  use Phoenix.Endpoint, otp_app: :a_elite_estrangeira

  @session_options [
    store: :cookie,
    key: "_a_elite_estrangeira_key",
    signing_salt:
      System.get_env("SESSION_SIGNING_SALT") ||
        Base.encode64(:crypto.strong_rand_bytes(8)),
    encryption_salt:
      System.get_env("SESSION_ENCRYPTION_SALT") ||
        Base.encode64(:crypto.strong_rand_bytes(16)),
    same_site: "Lax",
    secure: true,
    max_age: 30 * 60
  ]

  @live_connect [session: @session_options]

  defp content_security_policy(nonce) do
    "default-src 'self'; script-src 'self' 'nonce-#{nonce}'; style-src 'self' 'nonce-#{nonce}'; style-src-attr 'unsafe-inline'; img-src 'self'; media-src 'self' https://res.cloudinary.com; font-src 'self' https://res.cloudinary.com; connect-src 'self' wss://localhost:666 ws://localhost:666 wss://127.0.0.1:666; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'"
  end
  @permissions_policy "camera=(), microphone=(), geolocation=(), payment=(), usb=(), accelerometer=(), gyroscope=(), magnetometer=(), fullscreen=(), picture-in-picture=(), display-capture=(), clipboard-read=(), clipboard-write=(), web-share=(), bluetooth=(), serial=(), hid=(), midi=(), encrypted-media=(), xr-spatial-tracking=()"

  socket "/live", Phoenix.LiveView.Socket,
    websocket: [connect_info: @live_connect],
    longpoll: [connect_info: @live_connect]

  if Mix.env() != :test do
    plug Plug.SSL, host: "localhost:666", hsts: false, exclude: []
  end

  plug Plug.Static, cache_control_for_vsn_requests: "public, max-age=31536000, immutable",
    at: "/",
    from: :a_elite_estrangeira,
    gzip: not code_reloading?,
    only: AEliteEstrangeiraWeb.static_paths(),
    raise_on_missing_only: code_reloading?

  if code_reloading? do
    socket "/phoenix/live_reload/socket", Phoenix.LiveReloader.Socket
    plug Phoenix.LiveReloader
    plug Phoenix.CodeReloader
  end

  plug Plug.RequestId
  plug Plug.Telemetry, event_prefix: [:phoenix, :endpoint]

  plug Plug.Parsers,
    parsers: [:urlencoded, :multipart, :json],
    length: 1_000_000,
    json_decoder: Phoenix.json_library()

  plug Plug.Head
  plug Plug.Session, @session_options
  plug AEliteEstrangeiraWeb.Plugs.CspNonce
  plug AEliteEstrangeiraWeb.Plugs.EliteThemeBoot
  plug AEliteEstrangeiraWeb.Plugs.EliteSiteI18n
  plug AEliteEstrangeiraWeb.Router

  def call(conn, opts) do
    conn
    |> register_before_send(fn conn ->
      conn =
        put_resp_header(
          conn,
          "content-security-policy",
          content_security_policy(conn.private[:csp_nonce])
        )
      conn = put_resp_header(conn, "permissions-policy", @permissions_policy)
      conn = put_resp_header(conn, "x-content-type-options", "nosniff")
      conn = put_resp_header(conn, "referrer-policy", "no-referrer")
      conn = put_resp_header(conn, "x-permitted-cross-domain-policies", "none")

      if conn.scheme == :https do
        put_resp_header(conn, "strict-transport-security", "max-age=31536000; includeSubDomains")
      else
        conn
      end
    end)
    |> super(opts)
  end
end
