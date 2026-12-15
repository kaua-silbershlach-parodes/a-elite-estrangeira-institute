defmodule AEliteEstrangeiraWeb.Plugs.EliteThemeBootAccount do
  @moduledoc """
  Account pages theme, resolved by the server.

  Replaces the former elite-theme-boot-account.js script, which read
  the same elite-academy-theme preference and set data-theme plus
  color-scheme on the root element. The value now comes from
  AEliteEstrangeiraWeb.Plugs.EliteThemeBoot, which assigns the
  preference before rendering.
  """

  alias AEliteEstrangeiraWeb.Plugs.EliteThemeBoot

  @doc "data-theme value for a stored preference."
  def data_theme(preference) do
    case EliteThemeBoot.preference(preference) do
      "dark" -> "dark"
      _other -> "light"
    end
  end
end
