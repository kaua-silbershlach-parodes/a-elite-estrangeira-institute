defmodule AEliteEstrangeiraWeb.Plugs.EliteSiteI18n do
  @moduledoc """
  Site language resolved and translated by the server.

  Replaces the former elite-site-i18n.js script, which read the
  elite-account-language preference from localStorage, fetched the
  dictionary for that code from /assets/i18n-site, and rewrote every
  text node and selected attribute in the browser. The preference now
  travels in a cookie with the same name, this plug assigns the
  language and its merged dictionary before rendering, and templates
  translate through `translate/2` and `translate_attribute/3`.

  The dictionary merge is the script's own: keys are the original
  page text, the English dictionary bridges source text to the target
  dictionary, and direct target entries fill the rest. pt-BR is the
  source language and is never rewritten. The language card and the
  account views stay excluded, and aria-label is never translated,
  because other code locates buttons by their exact aria-label.

  What cannot move server-side without a visible change is switching
  language in place with no reload, reacting to a change made in
  another tab or window through the storage event, and translating
  nodes injected later by client code. Server rendering covers the
  language chosen before the request; a live switch still needs the
  client to re-request or re-render.
  """

  import Plug.Conn

  @cookie "elite-account-language"
  @source_language "pt-BR"
  @translated_attributes ["placeholder", "title", "alt"]
  @excluded_selectors [
    "#elite-lang-card",
    "#elite-account-spa-host",
    "[data-geist-menu-button]",
    "[data-academy-ask-ai]"
  ]

  @dictionary_languages ~w(
    af am ar as az be bg bn bs ca cs cy da de el en-GB en es-ES es et eu
    fa fi fil fr-CA fr ga gl gu he hi hr hu hy id is it ja ka kk km kn ko
    ky lo lt lv mk ml mn mr ms my ne nl no or pa pl pt-PT ro ru si sk sl
    sq sr-Latn sr sv sw ta te th tr uk ur uz vi zh-CN zh-HK zh-TW zu
  )

  def init(opts), do: opts

  def call(conn, _opts) do
    conn = fetch_cookies(conn)
    language = language(conn.params["lang"] || conn.cookies[@cookie])

    conn
    |> put_resp_cookie(@cookie, language, max_age: 31_536_000, path: "/", same_site: "Lax")
    |> put_session(:elite_language, language)
    |> assign(:elite_language, language)
    |> assign(:elite_language_dictionary, dictionary(language))
  end

  @doc "Cookie carrying the language preference, same name as the former storage key."
  def cookie, do: @cookie

  @doc "Source language of the page text; it is never rewritten."
  def source_language, do: @source_language

  @doc "Languages with a dictionary under assets/i18n-site."
  def dictionary_languages, do: @dictionary_languages

  @doc "Attributes that may be translated. aria-label is deliberately absent."
  def translated_attributes, do: @translated_attributes

  @doc "Subtrees that stay untranslated: language card, account views, operated buttons."
  def excluded_selectors, do: @excluded_selectors

  @doc "Normalizes a stored preference, defaulting to the source language."
  def language(@source_language), do: @source_language
  def language(code) when code in @dictionary_languages, do: code
  def language(_code), do: @source_language

  @doc """
  Merged dictionary for a language, cached after the first load.
  The source language and unknown codes resolve to an empty map,
  which leaves the original text untouched, as the script did when a
  dictionary could not be loaded.
  """
  def dictionary(@source_language), do: %{}

  def dictionary(code) when code in @dictionary_languages do
    key = {__MODULE__, code}

    case :persistent_term.get(key, nil) do
      nil ->
        merged = merge(load_dictionary("en"), load_dictionary(code))
        :persistent_term.put(key, merged)
        merged

      merged ->
        merged
    end
  end

  def dictionary(_code), do: %{}

  @doc """
  Bridges source text to the target dictionary through English, then
  fills direct target entries, exactly as the script merged them.
  """
  def merge(english, target) when is_map(english) and is_map(target) do
    bridged =
      for {key, english_text} <- english,
          Map.has_key?(target, key),
          into: %{} do
        {english_text, target[key]}
      end

    Map.merge(target, bridged)
  end

  @doc """
  Translates one text node value, preserving its leading and trailing
  whitespace. Missing entries keep the original text.
  """
  def translate(dictionary, text) when is_map(dictionary) and is_binary(text) do
    case Map.fetch(dictionary, normalize(text)) do
      {:ok, translated} ->
        leading = Regex.run(~r/^\s*/, text) |> hd()
        trailing = Regex.run(~r/\s*$/, text) |> hd()
        leading <> translated <> trailing

      :error ->
        text
    end
  end

  @doc "Translates one attribute value; unlisted attributes stay untouched."
  def translate_attribute(dictionary, attribute, value)
      when attribute in @translated_attributes and is_binary(value) do
    Map.get(dictionary, normalize(value), value)
  end

  def translate_attribute(_dictionary, _attribute, value), do: value

  @doc "Lookup key normalization: collapsed whitespace, trimmed."
  def normalize(text), do: text |> String.replace(~r/\\s+/, " ") |> String.trim()

  defp load_dictionary(code) do
    path = dictionary_path(code)

    with {:ok, contents} <- File.read(path),
         {:ok, decoded} when is_map(decoded) <- Jason.decode(contents) do
      decoded
    else
      _ -> %{}
    end
  end

  defp dictionary_path(code) do
    priv =
      Path.join([
        :code.priv_dir(:a_elite_estrangeira),
        "static",
        "assets",
        "i18n-site",
        code <> ".json"
      ])

    if File.exists?(priv) do
      priv
    else
      Path.join(["assets", "i18n-site", code <> ".json"])
    end
  end
end
