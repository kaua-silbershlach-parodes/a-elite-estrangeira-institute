defmodule AEliteEstrangeiraWeb.SiteBundle71V03zxoJvkhJ9MHcPhY4uvq do
  @moduledoc """
  Site shell bundle inventory owned by the server.

  Converted from 71V03zxoJvkhJ9MHcPhY4uvq.js (5,981 lines), a generated
  renderer bundle whose sections are numbered modules: overlay manager,
  theme, context menu anchor, button loading, footer, academy command
  palette, desktop navigation, workspace header, context sliding
  highlight, mobile menu, profile menu, ask-ai panel, docs
  fundamentals, system utilities, navigation config, sidebar music and
  page-ready signaling.

  This module owns the section table, storage key, endpoints and event
  names as data. Overlay stacking, menus, search palette, highlight
  geometry, docs rendering and music playback remain browser behavior
  until the shell renders from the server.
  """

  @theme_key "zeit-theme"

  @sections [
    %{id: "00", name: "ui-overlay-manager", line: 4},
    %{id: "01", name: "theme", line: 439},
    %{id: "03", name: "context-menu-anchor", line: 549},
    %{id: "04", name: "button-loading", line: 663},
    %{id: "05", name: "footer", line: 767},
    %{id: "06", name: "academy-command", line: 798},
    %{id: "07", name: "desktop-navigation", line: 1156},
    %{id: "22", name: "illuminati-workspace", line: 1427},
    %{id: "08", name: "context-sliding-highlight", line: 1575},
    %{id: "09", name: "mobile-menu", line: 2611},
    %{id: "10", name: "profile-menu", line: 2850},
    %{id: "11", name: "ask-ai", line: 3117},
    %{id: "14", name: "docs-fundamentals", line: 4524},
    %{id: "15", name: "system-utilities-spa", line: 5351},
    %{id: "21", name: "navigation-config", line: 5652},
    %{id: "23", name: "sidebar-music", line: 5723},
    %{id: "99", name: "page-ready", line: 5970}
  ]

  @endpoints %{
    session: "/api/session",
    ask_ai: "/api/ask-ai",
    select_directory: "/api/illuminati/select-directory",
    ingest: "/api/illuminati/ingest",
    pet_open: "/api/pet/open",
    logout: "/api/auth/logout",
    docs_feedback: "/api/docs/feedback",
    docs_content: "/src/docs-content/",
    navigation: "/api/navigation"
  }

  @events ["ui-overlay:change", "illuminati:scan-started", "docs:content-updated"]

  @globals [
    "UIOverlayManager",
    "ContextMenuAnchor",
    "aeliteRuntime",
    "setSiteTheme",
    "initContextSlidingDocsSidebar"
  ]

  def theme_key, do: @theme_key
  def sections, do: @sections
  def section(id), do: Enum.find(@sections, &(&1.id == id))
  def endpoints, do: @endpoints
  def endpoint(name), do: Map.get(@endpoints, name)
  def events, do: @events
  def globals, do: @globals

  @doc "Theme resolution shared with the account shell preference."
  def resolve_theme(preference, system_dark?) do
    case preference do
      "dark" -> "dark"
      "light" -> "light"
      "system" -> if system_dark?, do: "dark", else: "light"
      _ -> "light"
    end
  end
end
