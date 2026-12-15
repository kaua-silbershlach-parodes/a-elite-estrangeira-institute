defmodule AEliteEstrangeiraWeb.Plugs.CspNonce do
  @moduledoc """
  Generates a fresh Content Security Policy nonce for every request.

  The nonce is stored in `conn.private[:csp_nonce]` for the endpoint CSP
  header and in `conn.assigns[:csp_nonce]` for templates, so each rendered
  script tag carries the same value the policy allows.
  """

  import Plug.Conn

  def init(opts), do: opts

  def call(conn, _opts) do
    nonce = 18 |> :crypto.strong_rand_bytes() |> Base.encode64()

    conn
    |> put_private(:csp_nonce, nonce)
    |> assign(:csp_nonce, nonce)
  end
end
