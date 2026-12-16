defmodule AEliteEstrangeiraWeb.IlluminatiSiteDocNav do
  @moduledoc """
  Standalone document navigation and account language card, owned by
  the server.

  Replaces the former illuminati-site-doc-nav.js script. Every route already
  exists as a complete page prepared on the server; a click on a route
  item loads that page as a document instead of assembling anything in
  the browser, and items without a prepared page keep the default
  behavior. Inside the shell frame, route clicks are handed to the
  shell router as messages and the frame reports its location so the
  shell route state follows Back and Forward. The account layer loads
  on first intent on a login or signup menu item. The language card
  under the account menu is one expanding card: same width, 8px gap,
  the same language list and storage key as the account pages, and
  the list grows to the end of the screen keeping the header gap,
  never below 264px.
  """

  use Phoenix.Component

  @routes %{
    "/" => "/",
    "/pricing" => "/pricing",
    "/contact/sales" => "/sales.html",
    "/enterprise" => "/enterprise"
  }

  @account_sources [
    "/src/js/illuminati-site-account.js?v=20261113-3",
    "/src/js/illuminati-site-account-spa.js?v=20261115-11"
  ]

  @language_key "elite-account-language"
  @default_language {"pt-BR", "Português (Brasil)"}
  @language_codes ["af", "az", "bs", "ca", "cs", "cy", "da", "de", "et", "en-GB", "en", "es-ES", "es", "eu", "fil", "fr-CA", "fr", "ga", "gl", "hr", "id", "zu", "is", "it", "sw", "lv", "lt", "hu", "ms", "nl", "no", "uz", "pl", "pt-BR", "pt-PT", "ro", "sq", "sk", "sl", "sr-Latn", "fi", "sv", "vi", "tr", "el", "be", "bg", "ky", "kk", "mk", "mn", "ru", "sr", "uk", "ka", "hy", "he", "ur", "ar", "fa", "am", "ne", "mr", "hi", "as", "bn", "pa", "gu", "or", "ta", "te", "kn", "ml", "si", "th", "lo", "my", "km", "ko", "zh-HK", "ja", "zh-CN", "zh-TW"]
  @languages %{    "af" => "Afrikaans",
    "az" => "azərbaycan",
    "bs" => "bosanski",
    "ca" => "català",
    "cs" => "Čeština",
    "cy" => "Cymraeg",
    "da" => "Dansk",
    "de" => "Deutsch",
    "et" => "eesti",
    "en-GB" => "English (United Kingdom)",
    "en" => "English (United States)",
    "es-ES" => "Español (España)",
    "es" => "Español (Latinoamérica)",
    "eu" => "euskara",
    "fil" => "Filipino",
    "fr-CA" => "Français (Canada)",
    "fr" => "Français (France)",
    "ga" => "Gaeilge",
    "gl" => "galego",
    "hr" => "Hrvatski",
    "id" => "Indonesia",
    "zu" => "isiZulu",
    "is" => "íslenska",
    "it" => "Italiano",
    "sw" => "Kiswahili",
    "lv" => "latviešu",
    "lt" => "lietuvių",
    "hu" => "magyar",
    "ms" => "Melayu",
    "nl" => "Nederlands",
    "no" => "norsk",
    "uz" => "o‘zbek",
    "pl" => "polski",
    "pt-BR" => "Português (Brasil)",
    "pt-PT" => "Português (Portugal)",
    "ro" => "română",
    "sq" => "shqip",
    "sk" => "Slovenčina",
    "sl" => "slovenščina",
    "sr-Latn" => "srpski (latinica)",
    "fi" => "Suomi",
    "sv" => "Svenska",
    "vi" => "Tiếng Việt",
    "tr" => "Türkçe",
    "el" => "Ελληνικά",
    "be" => "беларуская",
    "bg" => "български",
    "ky" => "кыргызча",
    "kk" => "қазақ тілі",
    "mk" => "македонски",
    "mn" => "монгол",
    "ru" => "Русский",
    "sr" => "српски (ћирилица)",
    "uk" => "Українська",
    "ka" => "ქართული",
    "hy" => "հայերեն",
    "he" => "עברית",
    "ur" => "اردو",
    "ar" => "العربية",
    "fa" => "فارسی",
    "am" => "አማርኛ",
    "ne" => "नेपाली",
    "mr" => "मराठी",
    "hi" => "हिन्दी",
    "as" => "অসমীয়া",
    "bn" => "বাংলা",
    "pa" => "ਪੰਜਾਬੀ",
    "gu" => "ગુજરાતી",
    "or" => "ଓଡ଼ିଆ",
    "ta" => "தமிழ்",
    "te" => "తెలుగు",
    "kn" => "ಕನ್ನಡ",
    "ml" => "മലയാളം",
    "si" => "සිංහල",
    "th" => "ไทย",
    "lo" => "ລາວ",
    "my" => "မြန်မာ",
    "km" => "ខ្មែរ",
    "ko" => "한국어",
    "zh-HK" => "中文（香港）",
    "ja" => "日本語",
    "zh-CN" => "简体中文",
    "zh-TW" => "繁體中文"
  }

  @card_class "m-0 text-sm p-2 overscroll-contain shadow-[var(--ds-shadow-menu)] rounded-[12px] outline-none bg-[var(--ds-background-100)] overflow-x-hidden"
  @item_class "link_link__hbWKh no-underline outline-none cursor-pointer flex items-center px-2 h-10 rounded-[6px] text-[var(--ds-gray-1000)] w-full"
  @card_style_id "elite-lang-card-css"
  @card_css "#elite-lang-card .elite-lang-item:hover{background:var(--ds-gray-alpha-100)}#elite-lang-card .elite-lang-item[data-on='1']{background:var(--ds-gray-alpha-100)}#elite-lang-card ul{--context-highlight-background:var(--ds-gray-alpha-200)}#elite-lang-card ul::before{box-shadow:inset 0 0 0 1px var(--ds-gray-alpha-300)}#elite-lang-card ul[data-context-sliding-highlight] .elite-lang-item:hover{background:transparent}#elite-lang-card ul[data-context-sliding-highlight] .elite-lang-item[data-on='1']{background:transparent}#elite-lang-card ul{scrollbar-width:none;-ms-overflow-style:none}#elite-lang-card ul::-webkit-scrollbar{display:none;width:0;height:0}"
  @list_min_height 264
  @selected_scroll_offset 88

  def routes, do: @routes
  def account_sources, do: @account_sources
  def language_key, do: @language_key
  def default_language, do: @default_language
  def languages, do: @languages
  def card_class, do: @card_class
  def item_class, do: @item_class
  def card_style_id, do: @card_style_id
  def card_css, do: @card_css
  def list_min_height, do: @list_min_height
  def selected_scroll_offset, do: @selected_scroll_offset

  @doc """
  Prepared document for a route target, or nil when the item has no
  prepared page and keeps the default behavior.
  """
  def destination(nil), do: nil

  def destination(target) when is_binary(target) do
    cond do
      Map.has_key?(@routes, target) -> @routes[target]
      String.ends_with?(target, ".html") -> target
      true -> nil
    end
  end

  @doc """
  Click decision for a route item: `:default` for modified clicks,
  unknown targets and the current page; `{:frame, target}` inside
  the shell; `{:document, destination}` opened directly.
  """
  def click_decision(target, current_path, framed, modifiers \\ []) do
    destination = destination(target)

    cond do
      modifiers != [] -> :default
      is_nil(destination) -> :default
      destination == current_path -> :default
      framed -> {:frame, target}
      true -> {:document, destination}
    end
  end

  @doc "Header state pinned the instant a destination is clicked."
  def pinned_header(target, items) do
    Enum.map(items, fn item ->
      active = item == target

      %{target: item, aria_current: if(active, do: "page"), highlight_active: active}
    end)
  end

  @doc "Account view for a menu link path, or nil outside login and signup."
  def account_view(path) when path in ["/login", "/login.html"], do: :login
  def account_view(path) when path in ["/signup", "/signup.html"], do: :signup
  def account_view(_path), do: nil

  @doc "Current language pair for a stored code, defaulting as before."
  def current_language(code) do
    case @languages[code] do
      nil -> @default_language
      name -> {code, name}
    end
  end

  @doc """
  Expanded list height: grows to the end of the screen keeping the
  header gap, never below the 264px floor.
  """
  def list_height(viewport_height, gap, list_top, bottom_padding) do
    target = viewport_height - gap - list_top - bottom_padding
    if target > @list_min_height, do: target, else: @list_min_height
  end

  @doc "Scroll position that reveals the selected language."
  def selected_scroll(delta), do: max(0, delta - @selected_scroll_offset)

  @doc """
  Renders the language card. Assigns: `:current` (code), `:open`.
  """
  def language_card(assigns) do
    {_code, label} = current_language(assigns[:current])

    assigns =
      assigns
      |> assign_new(:open, fn -> false end)
      |> assign(
        label: label,
        languages: Enum.sort_by(@languages, fn {code, _} -> language_order(code) end),
        card: @card_class,
        item: @item_class
      )

    ~H"""
    <div id="elite-lang-card" class={@card} style="margin:8px 0 0">
      <div>
        <button
          type="button"
          class={@item}
          phx-click={Phoenix.LiveView.JS.toggle(to: "#elite-lang-list")}
          aria-haspopup="listbox"
          aria-expanded={to_string(@open)}
          style="background:none;border:0;font:inherit;--geist-icon-size:18px"
        >
          <span class="truncate" style="flex:1;text-align:left;padding:0 8px">{ @label }</span>
        </button>
      </div>
      <ul
        id="elite-lang-list"
        role="listbox"
        aria-label="Idioma"
        style="display:none;max-height:264px;overflow-y:auto;margin:0;padding:0;list-style:none"
      >
        <li :for={{code, name} <- @languages} role="presentation" style="list-style:none">
          <button
            type="button"
            phx-click="select_language"
            phx-value-code={code}
            class={@item <> " elite-lang-item"}
            role="option"
            data-code={code}
            lang={code}
            data-on={if code == @current, do: "1"}
            aria-selected={to_string(code == @current)}
            aria-current={if code == @current, do: "page"}
            style="background:none;border:0;text-align:left;font:inherit"
          >
            <span class="truncate">{ name }</span>
          </button>
        </li>
      </ul>
    </div>
    """
  end

  defp language_order(code), do: Enum.find_index(language_codes(), &(&1 == code)) || 0

  defp language_codes, do: @language_codes
end
