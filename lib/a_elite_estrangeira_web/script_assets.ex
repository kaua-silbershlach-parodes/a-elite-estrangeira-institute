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

  defp script_path(name) do
    priv =
      Path.join([:code.priv_dir(:a_elite_estrangeira), "static", "assets", "js", name])

    if File.exists?(priv) do
      priv
    else
      Path.join(["assets", "js", name])
    end
  end
end
