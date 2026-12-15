defmodule AEliteEstrangeiraWeb.Downloader do
  @moduledoc """
  JSON download rendered by the server.

  Replaces the former downloader.js LiveView hook, which received the
  export payload over the socket and built a Blob in the browser. The
  export now assigns a data URI built here and the template renders a
  plain download link, with the same safe filename rule.
  """

  @doc "Only plain .json filenames may be downloaded."
  def safe_filename?(filename) when is_binary(filename) do
    String.length(filename) > 0 and String.ends_with?(filename, ".json") and
      not String.contains?(filename, ["/", "\\", ".."])
  end

  def safe_filename?(_filename), do: false

  @doc "Builds the download href for a JSON payload, or nil when unsafe."
  def data_uri(filename, json) do
    if safe_filename?(filename) do
      "data:application/json;base64," <> Base.encode64(json)
    end
  end
end
