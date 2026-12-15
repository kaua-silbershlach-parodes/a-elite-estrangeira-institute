defmodule AEliteEstrangeiraWeb.NavigationHoverOriginal do
  @moduledoc """
  Sliding highlight groups defined by the server.

  Replaces the definition half of the former
  navigation-hover-original.js script, which discovered four groups
  in the browser, stamped the container and item attributes, and
  moved one highlight surface between items. The group definitions,
  the attributes each container and item renders with, the reveal
  attributes for header panels and the highlight geometry now live
  here, so templates render the registered state directly instead of
  the script stamping it after load.

  The movement itself stays in the browser: it needs live hover,
  element geometry, scroll offsets, resize observation, panels
  portalled outside the header list, and groups mounted on demand by
  account code. The header pill must also stay pinned to its trigger
  while the pointer crosses into the open panel, with the gap grace
  defined here. Server rendering can bake the resting geometry of
  the current page item, but following the pointer cannot move
  server-side without changing the hover the visitor sees.
  """

  @header_gap_grace_ms 160
  @reveal_title_count 3

  @groups [
    %{
      variant: "header-nav",
      container_selector: "#header-wrapper .navigation-menu_list__1vwjh",
      item_selector: ":scope > a, :scope > button",
      panel_selector: ".navigation-menu_content__VYOa5",
      trigger_selector: ".navigation-menu_trigger__AmZ48"
    },
    %{
      variant: "faq-list",
      container_selector: "#pricing-faq",
      item_selector: "details > summary .faq-hit"
    },
    %{
      variant: "lang-list",
      container_selector: "#elite-lang-card ul",
      item_selector: "button.elite-lang-item"
    },
    %{
      variant: "account-menu",
      container_selector: "#profile-menu",
      item_selector: "a"
    }
  ]

  @doc "The four sliding highlight groups, in registration order of the script."
  def groups, do: @groups

  @doc "One group definition by variant."
  def group(variant), do: Enum.find(@groups, &(&1.variant == variant))

  @doc "Grace period before an engaged header trigger releases its pill."
  def header_gap_grace_ms, do: @header_gap_grace_ms

  @doc """
  Attributes a group container renders with, replacing the stamps the
  script applied at registration. Visibility starts false until the
  resting or hovered item geometry is known.
  """
  def container_attrs(variant) do
    %{
      "data-sliding-highlight-ready" => "true",
      "data-context-sliding-highlight" => "",
      "data-context-highlight-variant" => variant,
      "data-context-highlight-visible" => "false"
    }
  end

  @doc "Attributes every item in a group renders with."
  def item_attrs(active \\ false) do
    attrs = %{"data-sliding-highlight-item" => "true"}
    if active, do: Map.put(attrs, "data-context-highlight-active", "true"), else: attrs
  end

  @doc """
  Reveal attributes for one header panel node by index: the first
  three headings and links reveal as titles, the rest as items.
  """
  def reveal_attrs(index) when is_integer(index) and index >= 0 do
    %{
      "data-globe-info-reveal" => if(index < @reveal_title_count, do: "title", else: "item"),
      "--globe-info-reveal-index" => Integer.to_string(index)
    }
  end

  @doc "Panel attribute marking the staggered reveal as running."
  def reveal_loading_attr, do: {"data-globe-info-loading", "true"}

  @doc """
  Highlight geometry for a target inside its container, the same
  mathematics the script wrote into the container style: target
  offset from the container plus its scroll, with target size.
  Rects are maps with left, top, width and height.
  """
  def highlight_geometry(container_rect, target_rect, scroll \\ %{left: 0, top: 0}) do
    %{
      "--context-highlight-x" =>
        px(target_rect.left - container_rect.left + scroll.left),
      "--context-highlight-y" =>
        px(target_rect.top - container_rect.top + scroll.top),
      "--context-highlight-width" => px(target_rect.width),
      "--context-highlight-height" => px(target_rect.height)
    }
  end

  @doc "Inline style string for a highlight geometry map."
  def highlight_style(geometry) do
    geometry
    |> Enum.sort()
    |> Enum.map_join(" ", fn {property, value} -> "#{property}: #{value};" end)
  end

  @doc """
  Resting target rule: the engaged header trigger wins, otherwise
  the item marked as the current page. Hover outranks both in the
  browser, which is why this only decides the resting state.
  """
  def resting_target(engaged, current_page), do: engaged || current_page

  defp px(value), do: :erlang.float_to_binary(value * 1.0, decimals: 2) <> "px"
end
