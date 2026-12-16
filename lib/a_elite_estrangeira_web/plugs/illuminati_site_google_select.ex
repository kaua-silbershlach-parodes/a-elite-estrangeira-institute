defmodule AEliteEstrangeiraWeb.Plugs.IlluminatiSiteGoogleSelect do
  @moduledoc """
  Account-style select picker, rendered by the server.

  Replaces the former illuminati-site-google-select.js script: the picker used
  on the account pages (month, day, year and gender), reused by the
  imported forms. The native select stays in the form, hidden, as the
  data model; the server renders the same picker markup the script
  built (wrap, button, listbox, options) with the same stylesheet,
  and choosing an option sets the select value and fires input and
  change on it. Opening, choosing and keyboard behavior follow the
  original component: at most five options are visible, the list
  rotates so the selected option sits centered, arrows wrap, Home and
  End jump, and Escape closes.
  """

  use Phoenix.Component

  @css_id "elite-google-select-css"
  @wrap_class "locale-wrap field-picker"
  @button_class "locale"
  @list_class "locale-list"
  @option_class "locale-option"
  @max_visible 5
  @option_height 48
  @drag_threshold 5

  def css_id, do: @css_id
  def wrap_class, do: @wrap_class
  def button_class, do: @button_class
  def list_class, do: @list_class
  def option_class, do: @option_class
  def max_visible, do: @max_visible
  def option_height, do: @option_height
  def drag_threshold, do: @drag_threshold

  @doc "The picker stylesheet, identical to the former injected CSS."
  def css do
    """
.field-picker{--surface:#fff;--ink:#18181b;--muted:#52525b;--field:#71717a;--link:#0b57d0;--control-hover:#eaf1fd;--error:#b3261e}
.dark-theme .field-picker{--surface:#141414;--ink:#f5f5f5;--muted:#b8b8b8;--field:#777;--link:#a8c7fa;--control-hover:#243044;--error:#ffb4ab}
.locale-wrap{position:relative;width:min(200px,100%);flex:none;font-size:12px}
.locale{width:100%;min-height:32px;display:flex;align-items:center;justify-content:space-between;gap:14px;padding:0 16px;border:0;border-radius:8px;background:transparent;color:var(--ink);text-align:start}
.locale:hover,.locale[aria-expanded="true"]{background:var(--control-hover)}
.locale:focus-visible{outline:none}
.locale[aria-expanded="true"]{outline:2px solid var(--link);outline-offset:-2px}
.locale::after{content:"";border:4px solid transparent;border-bottom:0;border-top-color:var(--muted)}
.locale[aria-expanded="true"]::after{transform:rotate(180deg)}
.locale-list{position:absolute;z-index:5;inset-inline:0;margin:0;padding:0;overflow:auto;overscroll-behavior:contain;list-style:none;background:color-mix(in srgb,var(--surface) 98%,transparent);border-radius:5px;box-shadow:0 3px 12px #0004,0 0 0 1px #80808026}
.locale-list::before{content:"";position:absolute;inset-inline:0;top:0;height:48px;border-radius:4px;background:color-mix(in srgb,var(--link) 16%,var(--surface));box-shadow:0 2px 6px #0002;transform:translate3d(var(--highlight-x,0px),var(--highlight-offset,0px),0);transition:transform 180ms cubic-bezier(.2,.8,.2,1);pointer-events:none}
.locale-list[data-glass]::before{display:block}
.locale-list[data-dragging]::before{transition:none}
.locale-list[data-dragging],.locale-list[data-dragging] .locale-option{cursor:grabbing}
.locale-glass{display:none;position:absolute;top:0;left:0;z-index:2;pointer-events:none;border-radius:4px;box-shadow:0 2px 7px #0003;will-change:transform}
.locale-list[data-positioning]::before{transition:none}
.locale-option{position:relative;display:block;width:100%;height:48px;padding:0 16px;border:0;background:transparent;color:var(--ink);text-align:start;font-size:12px;user-select:none}
.locale-option[aria-selected="true"]{font-weight:600}
.locale-option:focus-visible{outline:none}
.select-field:has(.field-picker)::after{display:none}
.field-picker{width:100%;margin-top:5px}
.field-picker .locale{min-height:48px;padding-inline:8px 14px;border:1px solid var(--field);background:var(--surface);font-size:14px}
.field-picker .locale[aria-invalid="true"]{border-color:var(--error)}
.field-picker .locale-list{min-width:100%}
.field-picker .locale-option{font-size:14px;padding-inline:8px}
*,.locale-list::before{scroll-behavior:auto!important;transition:none!important}
@media(prefers-reduced-motion:reduce){.locale-list::before{scroll-behavior:auto!important;transition:none!important}}
    """
  end

  @doc "Style tag for the picker stylesheet, emitted once per page."
  def style(assigns) do
    assigns = assign(assigns, css_id: @css_id, css: css())

    ~H"""
    <style id={@css_id} nonce={assigns[:csp_nonce]}><%= Phoenix.HTML.raw(@css) %></style>
    """
  end

  @doc """
  Options that enter the picker: only options with a value, mirroring
  the former filter. Each option is a `{value, label}` pair or a map
  with `:value` and `:label`.
  """
  def picker_options(options) do
    Enum.filter(options, fn
      {value, _label} -> value not in [nil, ""]
      %{value: value} -> value not in [nil, ""]
    end)
  end

  @doc """
  Visible window size: at most five options, reduced to an odd count
  so the selected option can sit centered.
  """
  def visible_count(total) do
    count = min(@max_visible, total)
    if rem(count, 2) == 0, do: count - 1, else: count
  end

  @doc """
  Rotates options so the selected index sits at the center of the
  visible window, mirroring the former opening order. With no
  selection the order is unchanged.
  """
  def rotated(options, selected_index) do
    total = length(options)

    if total == 0 or is_nil(selected_index) do
      options
    else
      center = div(visible_count(total), 2)
      start = Integer.mod(selected_index - center, total)
      Enum.drop(options, start) ++ Enum.take(options, start)
    end
  end

  @doc "Next focus index for keyboard navigation; arrows wrap around."
  def key_index(_current, "Home", _total), do: 0
  def key_index(_current, "End", total), do: total - 1
  def key_index(current, "ArrowDown", total), do: Integer.mod(current + 1, total)
  def key_index(current, "ArrowUp", total), do: Integer.mod(current - 1, total)
  def key_index(current, _key, _total), do: current

  @doc """
  Renders the picker for a select. Assigns: `:id`, `:label`,
  `:options`, `:selected` (value), `:invalid` and `:open`.
  """
  def picker(assigns) do
    options = picker_options(assigns.options)
    selected = Enum.find(options, fn {value, _} -> value == assigns[:selected] end)

    assigns =
      assigns
      |> assign_new(:invalid, fn -> false end)
      |> assign_new(:open, fn -> false end)
      |> assign(options: options, selected_label: selected && elem(selected, 1), wrap: @wrap_class, button: @button_class, list: @list_class, option: @option_class)

    ~H"""
    <div class={@wrap}>
      <button
        type="button"
        class={@button}
        aria-label={@label}
        aria-haspopup="listbox"
        aria-expanded={to_string(@open)}
        aria-controls={"#{@id}-choices"}
        aria-invalid={to_string(@invalid)}
      >
        <span><%= @selected_label %></span>
      </button>
      <ul
        class={@list}
        id={"#{@id}-choices"}
        role="listbox"
        aria-label={@label}
        hidden={!@open}
      >
        <li :for={{value, label} <- @options} role="presentation">
          <button
            type="button"
            class={@option}
            tabindex="-1"
            role="option"
            aria-selected={to_string(value == @selected)}
            data-value={value}
          >
            <%= label %>
          </button>
        </li>
      </ul>
    </div>
    """
  end
end
