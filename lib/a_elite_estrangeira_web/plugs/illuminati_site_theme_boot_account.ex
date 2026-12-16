defmodule AEliteEstrangeiraWeb.Plugs.IlluminatiSiteThemeBootAccount do
  @moduledoc """
  Account pages theme, resolved by the server.

  Replaces the former illuminati-site-theme-boot-account.js script, which read
  the same elite-academy-theme preference and set data-theme plus
  color-scheme on the root element. The value now comes from
  AEliteEstrangeiraWeb.Plugs.IlluminatiSiteThemeBoot, which assigns the
  preference before rendering.
  """

  alias AEliteEstrangeiraWeb.Plugs.IlluminatiSiteThemeBoot

  @doc "data-theme value for a stored preference."
  def data_theme(preference) do
    case IlluminatiSiteThemeBoot.preference(preference) do
      "dark" -> "dark"
      _other -> "light"
    end
  end
end
