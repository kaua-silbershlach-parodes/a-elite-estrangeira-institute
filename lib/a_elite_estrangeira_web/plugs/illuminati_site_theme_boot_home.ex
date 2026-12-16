defmodule AEliteEstrangeiraWeb.Plugs.IlluminatiSiteThemeBootHome do
  @moduledoc """
  Home theme preference and boot guards, owned by the server.

  Extends the theme half already converted from
  illuminati-site-theme-boot-home.js: the preference is read from the
  elite-academy-theme cookie (the legacy zeit-theme value still wins
  when present, as in the script), defaults to system on the home
  page, and resolves against the visitor color scheme. Root classes,
  color-scheme, background, imported scope classes and the theme
  switcher radio state are all decided here so the root layout and
  templates render them directly instead of the script toggling them
  after first paint.

  The script also carried browser-only guards that cannot move
  server-side without changing behavior, and they are defined here
  for the remaining client hook: keeping footer placeholder links in
  place, swallowing focus and click on an already open header menu
  trigger, queueing early navigation clicks until the router boots,
  undoing the automatic Ask AI focus on touch devices, pinning the
  header highlight before the hover manager loads, and resyncing the
  theme across documents on storage, pageshow, focus, visibility and
  same-origin message events. A system preference change mid-session
  likewise only the browser can observe.
  """

  @cookie "elite-academy-theme"
  @legacy_cookie "zeit-theme"
  @preferences ["system", "light", "dark"]
  @cookie_max_age 31_536_000
  @scope_selectors [".elite-pricing-scope", ".elite-sales-scope", ".elite-enterprise-scope"]
  @switcher_selector ~s(fieldset.theme-switcher_root__DrzBE input[type="radio"])
  @placeholder_link_selector ~s(a[data-placeholder-link="true"])
  @menu_trigger_selector "button.navigation-menu_trigger__AmZ48"
  @early_nav_targets ["/pricing", "/contact/sales", "/enterprise"]
  @early_nav_paths ["/", "/index.html"]
  @ask_ai_focus_window_ms 900
  @ask_ai_scroll_resets_ms [0, 60, 180]
  @resync_events ~w(storage pageshow visibilitychange focus message)

  @doc "Cookie carrying the theme preference, same name as the former storage key."
  def cookie, do: @cookie

  @doc "Legacy preference key, read first when present."
  def legacy_cookie, do: @legacy_cookie

  @doc "Accepted preference values."
  def preferences, do: @preferences

  @doc "Cookie lifetime the script wrote: one year, path /, same-site lax."
  def cookie_options, do: [path: "/", max_age: @cookie_max_age, same_site: "Lax"]

  @doc "Normalizes a stored preference; the home page defaults to system."
  def preference(value) when value in @preferences, do: value
  def preference(_value), do: "system"

  @doc "Preference from a cookie map, with the legacy key taking precedence."
  def preference_from_cookies(cookies) when is_map(cookies) do
    preference(cookies[@legacy_cookie] || cookies[@cookie])
  end

  @doc "Resolved theme for a preference and the visitor system scheme."
  def resolved_theme("system", system_dark?), do: if(system_dark?, do: "dark", else: "light")

  def resolved_theme(preference, _system_dark?),
    do: preference |> preference() |> resolved_explicit()

  defp resolved_explicit("dark"), do: "dark"
  defp resolved_explicit(_preference), do: "light"

  @doc """
  Root class for the home page from a stored preference. System
  leaves the class empty so the prefers-color-scheme rules decide,
  matching the script before it resolved the scheme itself.
  """
  def theme_class("dark"), do: "dark-theme"
  def theme_class("light"), do: "light-theme"
  def theme_class(_preference), do: nil

  @doc "Root class once the scheme is known, as the script applied it."
  def resolved_root_class(resolved), do: resolved <> "-theme"

  @doc "Root color-scheme value for a resolved theme."
  def color_scheme(resolved), do: resolved

  @doc "Root background the script painted before first frame."
  def background_color("dark"), do: "#000"
  def background_color(_resolved), do: "#fff"

  @doc "Imported pricing, sales and enterprise scopes synced with the theme."
  def scope_selectors, do: @scope_selectors

  @doc "Classes applied to each imported scope for a resolved theme."
  def scope_classes("dark"), do: ["dark-theme", "dark"]
  def scope_classes(_resolved), do: ["light-theme"]

  @doc "Theme switcher radios whose checked state mirrors the preference."
  def switcher_selector, do: @switcher_selector

  @doc "Whether the switcher radio for a value renders checked."
  def radio_checked?(preference, value), do: preference(preference) == value

  @doc "Footer placeholder links whose click and auxclick stay in place."
  def placeholder_link_selector, do: @placeholder_link_selector

  @doc "Header menu triggers guarded while their panel is already open."
  def menu_trigger_selector, do: @menu_trigger_selector

  @doc "Whether a trigger state counts as open for the focus and click guard."
  def menu_trigger_open?(aria_expanded, data_state) do
    aria_expanded == "true" or data_state == "open"
  end

  @doc "Navigation targets queued when clicked before the router boots."
  def early_nav_targets, do: @early_nav_targets

  @doc "Documents where the early navigation queue arms: the shell root only."
  def early_nav_paths, do: @early_nav_paths

  @doc "Whether an early click is queued instead of navigating."
  def queue_early_nav?(path, target, router_ready?) do
    not router_ready? and path in @early_nav_paths and target in @early_nav_targets
  end

  @doc "Window after the Ask AI panel opens in which automatic focus is undone on touch."
  def ask_ai_focus_window_ms, do: @ask_ai_focus_window_ms

  @doc "Delays at which the Ask AI panel scroll returns to the top after opening."
  def ask_ai_scroll_resets_ms, do: @ask_ai_scroll_resets_ms

  @doc "Events that resync the theme from storage across documents."
  def resync_events, do: @resync_events

  @doc "Whether a storage event key triggers a theme resync."
  def resync_key?(key), do: key in [@legacy_cookie, @cookie, nil]
end
