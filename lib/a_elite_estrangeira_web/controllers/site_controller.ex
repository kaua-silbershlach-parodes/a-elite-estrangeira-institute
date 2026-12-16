defmodule AEliteEstrangeiraWeb.SiteController do
  use AEliteEstrangeiraWeb, :controller

  def page(conn, %{"page" => page}) do
    file = Path.join([:code.priv_dir(:a_elite_estrangeira), "static", page <> ".html"])

    if File.exists?(file) do
      conn |> put_resp_content_type("text/html") |> send_resp(200, File.read!(file))
    else
      send_resp(conn, 404, "Not Found")
    end
  end

  def blank(conn, _params) do
    script = AEliteEstrangeiraWeb.ScriptAssets.data_uri("drag-notice-original.js")
    nonce = conn.assigns[:csp_nonce]

    html =
      "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><link rel=\"stylesheet\" href=\"/src/css/tHfDmB9dATrJZUyEB19-nh8Rz4M7vsBvV2oqBYAAcSKnuMnkpMw1SbpSVC40uq9n81TXjIyXI9uBfRiFN3RnMw.css\"><link rel=\"stylesheet\" href=\"/src/css/s2zqktoUTMZTFBPhpbYzLNy2P39jegWnQwmgjApyjmTgEbUFJyMQNqpRdojKLLS0WFAEJ7vyrNkN2vSW9E_6ww.css\"></head><body><div data-elite-original-drag-notice></div><script src=\"#{script}\" nonce=\"#{nonce}\"></script></body></html>"

    conn |> put_resp_content_type("text/html") |> send_resp(200, html)
  end

  def script(conn, %{"file" => file}) do
    digest = String.trim_trailing(file, ".js")

    case AEliteEstrangeiraWeb.ScriptAssets.body_for_digest(digest) do
      nil ->
        send_resp(conn, 404, "Not Found")

      body ->
        conn
        |> put_resp_content_type("text/javascript")
        |> put_resp_header("cache-control", "public, max-age=31536000, immutable")
        |> send_resp(200, body)
    end
  end

  def navigation(conn, _params), do: json(conn, %{})
  def session(conn, _params), do: json(conn, %{})
end
