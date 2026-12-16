defmodule AEliteEstrangeiraWeb.ScriptAssets do
  @moduledoc """
  Serves the site scripts as base64 data URIs.

  Each script file stays the single source of truth on disk. At render time
  its contents are encoded once and cached, and templates emit
  `<script src="data:text/javascript;base64,..." nonce="...">` tags, so no
  script file name or path is exposed in the page.
  """

  @doc """
  Returns the `data:text/javascript;base64,...` URI for a script in
  `priv/static/assets/js`, falling back to `assets/js` in development.
  """
  def data_uri(name) when is_binary(name) do
    path = script_path(name)
    %{mtime: mtime, size: size} = File.stat!(path)
    key = {__MODULE__, name, mtime, size}

    case :persistent_term.get(key, nil) do
      nil ->
        uri = "data:text/javascript;base64," <> Base.encode64(File.read!(path))
        :persistent_term.put(key, uri)
        uri

      uri ->
        uri
    end
  end

  @hashed ~w(71V03zxoJvkhJ9MHcPhY4uvq.js illuminati-site-route-state.js illuminati-site-spa-router.js navigation-hover-original.js drag-notice-original.js illuminati-site-audio-sound.js sound-toggle.js illuminati-site-agent-md.js illuminati-site-sound-loader.js)

  def hashed?(name), do: name in @hashed

  def hashed_path(name) when is_binary(name) do
    "/elite-js/" <> digest(name) <> ".js"
  end

  def app_path do
    "/elite-js/" <> digest("app.js") <> ".js"
  end

  def body_for_digest(digest) when is_binary(digest) do
    Enum.find_value(@hashed ++ ["app.js"], fn name ->
      if digest(name) == digest, do: File.read!(script_path(name))
    end)
  end

  defp digest(name) do
    :crypto.hash(:sha256, File.read!(script_path(name)))
    |> Base.encode16(case: :lower)
    |> binary_part(0, 32)
  end

  defp script_path(name) do
    min = Path.join(["assets", "js", "min", name])

    priv =
      Path.join([:code.priv_dir(:a_elite_estrangeira), "static", "assets", "js", name])

    cond do
      name in @hashed and File.exists?(min) -> min
      File.exists?(priv) -> priv
      true -> Path.join(["assets", "js", name])
    end
  end
end
