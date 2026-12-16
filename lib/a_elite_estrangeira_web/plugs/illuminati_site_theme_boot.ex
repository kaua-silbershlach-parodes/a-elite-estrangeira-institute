defmodule AEliteEstrangeiraWeb.Plugs.IlluminatiSiteThemeBoot do
  @moduledoc """
  Theme preference resolved by the server.

  Replaces the former illuminati-site-theme-boot.js script, which read the
  elite-academy-theme preference from localStorage in the browser and
  toggled light-theme/dark-theme on the root element of every footer
  and navigation page. The preference now travels in a cookie with the
  same name, this plug assigns the root class before rendering, and
  templates render it directly. The default stays light, and the
  system preference leaves the class empty so the existing
  prefers-color-scheme rules in each page decide, exactly as the
  script resolved it.
  """

  import Plug.Conn

  @cookie "elite-academy-theme"
  @preferences ["light", "dark", "system"]

  def init(opts), do: opts

  def call(conn, _opts) do
    conn = fetch_cookies(conn)
    preference = preference(conn.cookies[@cookie])

    conn
    |> assign(:illuminati_site_theme_preference, preference)
    |> assign(:illuminati_site_theme_class, theme_class(preference))
  end

  @doc "Normalizes a stored preference, defaulting to light."
  def preference(value) when value in @preferences, do: value
  def preference(_value), do: "light"

  @doc "Root class for a preference; system defers to the media query."
  def theme_class("dark"), do: "dark-theme"
  def theme_class("system"), do: nil
  def theme_class(_preference), do: "light-theme"
end
