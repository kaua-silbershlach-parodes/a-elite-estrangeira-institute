defmodule AEliteEstrangeiraWeb.IlluminatiSiteAgentMd do
  @moduledoc """
  "View as Agent" footer button, resolved on the server.

  Replaces the former illuminati-site-agent-md.js script, which intercepted the
  footer button click and opened the Markdown version of the current
  page in a new tab. The URL rules are identical: a fixed
  `data-agent-md` destination wins, the root maps to `/index.md`, an
  `.html` path swaps its extension for `.md`, and any other path gets
  `.md` appended. Templates render the button as a plain link to
  `url_for/2` with `target="_blank"` and `rel="noopener"`.
  """

  @doc "Markdown URL for a route path, mirroring the former urlDaRota."
  def url_for_path(nil), do: "/index.md"
  def url_for_path("/"), do: "/index.md"

  def url_for_path(path) when is_binary(path) do
    if String.ends_with?(path, ".html") do
      String.replace_suffix(path, ".html", ".md")
    else
      path <> ".md"
    end
  end

  @doc """
  Markdown URL for the current page: the fixed destination when the
  button carries one, otherwise the current route path, otherwise the
  index.
  """
  def url_for(fixed, _route_path) when is_binary(fixed) and fixed != "", do: fixed
  def url_for(_fixed, route_path), do: url_for_path(route_path)

  @doc "Link attributes for the footer button."
  def link_attrs(fixed \\ nil, route_path \\ nil) do
    [
      href: url_for(fixed, route_path),
      target: "_blank",
      rel: "noopener",
      "data-footer-agent-icon": "true"
    ]
  end
end
