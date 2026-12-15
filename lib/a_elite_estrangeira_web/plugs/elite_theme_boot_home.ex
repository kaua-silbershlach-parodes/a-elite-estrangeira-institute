defmodule AEliteEstrangeiraWeb.Plugs.EliteThemeBootHome do
  @moduledoc """
  Home theme preference, resolved by the server.

  The home boot script also carries navigation pin, menu trigger,
  ask-ai focus and early navigation guards, which convert with the
  visual and core lots. Its theme part now lives here: the preference
  is read from the elite-academy-theme cookie by
  AEliteEstrangeiraWeb.Plugs.EliteThemeBoot, and the remaining script
  only mirrors the saved preference into that cookie.
  """

  alias AEliteEstrangeiraWeb.Plugs.EliteThemeBoot

  @doc "Root class for the home page from a stored preference."
  def theme_class(preference) do
    preference
    |> EliteThemeBoot.preference()
    |> EliteThemeBoot.theme_class()
  end
end
