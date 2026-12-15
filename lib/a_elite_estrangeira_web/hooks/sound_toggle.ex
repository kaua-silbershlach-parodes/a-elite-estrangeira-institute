defmodule AEliteEstrangeiraWeb.SoundToggle do
  @moduledoc """
  Sound toggle button state owned by the server.

  Replaces the state half of the former sound-toggle.js script, which
  read the enabled flag from `window.AEliteSound` and rendered it into
  the button as `data-sound`, `aria-pressed` and `aria-label`. The
  preference now travels in a cookie with the same name as the former
  localStorage key, so the button can be rendered in its final state
  before any client code runs.

  The hover and active videos inside the button stay a browser
  concern: starting, pausing and rewinding them on pointer, focus and
  sound-change events, honoring `prefers-reduced-motion`, cannot move
  server-side without changing what the visitor sees. Those events
  belong to the remaining client hook, driven by the selectors and
  labels defined here.
  """

  @cookie "asound-enabled"
  @button_selector "[data-sound-toggle]"
  @hover_video_selector ".sound-hover"
  @active_video_selector ".sound-active"
  @change_event "aelite:soundchange"
  @reduced_motion_query "(prefers-reduced-motion: reduce)"

  @doc "Cookie carrying the sound preference, same name as the former storage key."
  def cookie, do: @cookie

  @doc "Selector of the toggle button in the home template."
  def button_selector, do: @button_selector

  @doc "Selectors of the hover and active videos inside the button."
  def video_selectors, do: %{hover: @hover_video_selector, active: @active_video_selector}

  @doc "Event the audio runtime dispatches when the preference changes."
  def change_event, do: @change_event

  @doc "Media query that keeps both videos stopped when it matches."
  def reduced_motion_query, do: @reduced_motion_query

  @doc "Normalizes a stored preference; only the exact \"on\" value enables sound."
  def enabled?("on"), do: true
  def enabled?(_value), do: false

  @doc "Enabled flag from a cookie map, defaulting to off."
  def enabled_from_cookies(cookies) when is_map(cookies), do: enabled?(cookies[@cookie])

  @doc "Value rendered into the button data-sound attribute."
  def data_sound(enabled), do: if(enabled, do: "on", else: "off")

  @doc "Accessible label rendered for the current state."
  def aria_label(true), do: "Disable sound"
  def aria_label(false), do: "Enable sound"

  @doc """
  Attributes for the toggle button in its current state, matching the
  values the script rendered on boot, on click and on sound change.
  """
  def button_attrs(enabled) when is_boolean(enabled) do
    %{
      "data-sound-toggle" => true,
      "data-sound" => data_sound(enabled),
      "aria-pressed" => to_string(enabled),
      "aria-label" => aria_label(enabled)
    }
  end
end
