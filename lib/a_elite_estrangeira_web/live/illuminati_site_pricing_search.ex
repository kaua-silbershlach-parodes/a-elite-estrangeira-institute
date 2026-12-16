defmodule AEliteEstrangeiraWeb.IlluminatiSitePricingSearch do
  @moduledoc """
  Pricing feature search, filtered on the server.

  Replaces the former illuminati-site-pricing-search.js script, reproducing the
  original page behavior: comparison rows filter by feature name and
  description only, never by plan values; a matching group title keeps
  the whole group, a matching category title keeps the whole category,
  and an empty result shows the no-results message. Bands are the
  server-rendered sections: the first two and any sticky or fixed band
  are always visible, a band with a heading opens a group, the
  regional-pricing band is the group footer, the free-signup band is
  the page footer, and row bands hold cells in groups of four (name
  plus three plans) outside the guides.
  """

  @scope_class "elite-pricing-scope"
  @input_placeholder_prefix "Buscar recurso"
  @no_results_class "min-h-[60vh] pt-24"
  @no_results_message_class "sticky top-[calc(var(--header-height)+10rem)] px-6 text-center text-copy-16 text-gray-900"
  @regional_prefix "preços regionais"
  @signup_prefix "cadastre-se grátis"
  @guides_class "AMTIxG_guides"
  @grid_marker "AMTIxG_grid"
  @label_selector "span.text-label-14, p.text-copy-14"

  def scope_class, do: @scope_class
  def input_placeholder_prefix, do: @input_placeholder_prefix
  def no_results_class, do: @no_results_class
  def no_results_message_class, do: @no_results_message_class
  def guides_class, do: @guides_class
  def grid_marker, do: @grid_marker
  def label_selector, do: @label_selector

  @doc "Normalizes text exactly like the former norm: lowercase, single spaces, trimmed."
  def norm(text) do
    (text || "")
    |> String.downcase()
    |> String.replace(~r/\s+/u, " ")
    |> String.trim()
  end

  @doc "No-results message for a raw query."
  def no_results_message(raw), do: "Nenhum recurso corresponde a “" <> raw <> "”."

  @doc """
  Classifies bands into fixed bands, groups and the page footer.

  Each band is a map with `:class`, `:heading` (h3 text or nil),
  `:text` and `:cells` (searchable names of the first cell of each
  group of four, guides excluded). Returns
  `%{fixed: [...], groups: [...], footer: band | nil}` where a group
  is `%{head: band, title: normalized, items: [...], footer: band | nil}`
  and an item is `{:simple, band, corpus}` or
  `{:category, band, title, [sub_corpus]}`.
  """
  def classify(bands) do
    bands
    |> Enum.with_index()
    |> Enum.reduce(%{fixed: [], groups: [], footer: nil}, fn {band, idx}, acc ->
      class = band[:class] || ""

      cond do
        idx <= 1 or String.contains?(class, "sticky") or String.contains?(class, "fixed") ->
          %{acc | fixed: acc.fixed ++ [band]}

        band[:heading] ->
          group = %{head: band, title: norm(band[:heading]), items: [], footer: nil}
          %{acc | groups: acc.groups ++ [group]}

        acc.groups == [] ->
          acc

        String.starts_with?(norm(band[:text]), @regional_prefix) ->
          update_last_group(acc, &%{&1 | footer: band})

        String.starts_with?(norm(band[:text]), @signup_prefix) ->
          %{acc | footer: band}

        true ->
          update_last_group(acc, &%{&1 | items: &1.items ++ [item(band)]})
      end
    end)
  end

  defp update_last_group(acc, fun) do
    %{acc | groups: List.update_at(acc.groups, -1, fun)}
  end

  defp item(band) do
    case band[:cells] || [] do
      [] -> {:simple, band, ""}
      [only] -> {:simple, band, norm(only)}
      [title | subs] -> {:category, band, norm(title), Enum.map(subs, &norm/1)}
    end
  end

  @doc """
  Visibility for a raw query over classified bands.

  Returns `%{visible: MapSet of bands, subs: %{band => [boolean]},
  any_group: boolean, message: binary | nil}`. An empty query shows
  everything, matching the former reset.
  """
  def filter(classified, raw_query) do
    query = norm(raw_query)

    if query == "" do
      all =
        classified.fixed ++
          Enum.flat_map(classified.groups, fn group ->
            [group.head] ++
              Enum.map(group.items, &elem(&1, 1)) ++ List.wrap(group.footer)
          end) ++ List.wrap(classified.footer)

      %{visible: MapSet.new(all), subs: %{}, any_group: true, message: nil}
    else
      {visible, subs, any_group} =
        Enum.reduce(classified.groups, {MapSet.new(classified.fixed), %{}, false}, fn group,
                                                                                       {vis, subs,
                                                                                        any} ->
          title_match = String.contains?(group.title, query)

          {vis, subs, group_visible} =
            Enum.reduce(group.items, {vis, subs, title_match}, fn
              {:simple, band, corpus}, {vis, subs, group_visible} ->
                match = title_match or String.contains?(corpus, query)
                {put_if(vis, band, match), subs, group_visible or match}

              {:category, band, title, sub_corpora}, {vis, subs, group_visible} ->
                category_match = title_match or String.contains?(title, query)
                sub_visible = Enum.map(sub_corpora, &(category_match or String.contains?(&1, query)))
                category_visible = category_match or Enum.any?(sub_visible)

                {put_if(vis, band, category_visible), Map.put(subs, band, sub_visible),
                 group_visible or category_visible}
            end)

          vis = put_if(vis, group.head, group_visible)
          vis = if group.footer, do: put_if(vis, group.footer, group_visible), else: vis
          {vis, subs, any or group_visible}
        end)

      visible =
        if classified.footer,
          do: put_if(visible, classified.footer, any_group),
          else: visible

      %{
        visible: visible,
        subs: subs,
        any_group: any_group,
        message: if(any_group, do: nil, else: no_results_message(raw_query))
      }
    end
  end

  defp put_if(set, band, true), do: MapSet.put(set, band)
  defp put_if(set, _band, false), do: set
end
