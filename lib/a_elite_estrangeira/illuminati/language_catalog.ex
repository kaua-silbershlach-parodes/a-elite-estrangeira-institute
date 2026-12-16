defmodule AEliteEstrangeira.Illuminati.LanguageCatalog do
  @moduledoc """
  Language catalog lookup for alert enrichment.

  Reads the catalog of 7,511 languages and the 486 translatable
  languages from `languages/` in the application priv directory or
  the repository root. Lookup returns code, name, speaker population,
  endangerment status and translation tier only.
  """

  @catalog_file "languages/catalog.json"
  @translatable_file "languages/translatable.json"
  @search_file "languages/search.json"

  def lookup(code) when is_binary(code) do
    code = String.downcase(code)

    case Map.fetch(catalog(), code) do
      {:ok, entry} ->
        {:ok, Map.put(entry, :tier, tier(code))}

      :error ->
        {:error, :unknown_language}
    end
  end

  def lookup(_code), do: {:error, :unknown_language}

  def search(query, limit \\ 10)

  def search(query, limit) when is_binary(query) and is_integer(limit) do
    needle = String.downcase(query)
    limit = limit |> max(1) |> min(50)

    search_index()
    |> Enum.filter(fn entry -> String.contains?(String.downcase(entry.name), needle) end)
    |> Enum.take(limit)
  end

  def search(_query, _limit), do: []

  def summary(code) do
    case lookup(code) do
      {:ok, entry} ->
        %{
          language_code: entry.code,
          language_name: entry.name,
          language_speakers: entry.speakers,
          language_status: entry.status,
          language_tier: entry.tier,
          language_translated_keys: entry.translated_keys,
          language_total_keys: entry.total_keys
        }

      {:error, _reason} ->
        %{
          language_code: nil,
          language_name: nil,
          language_speakers: 0,
          language_status: nil,
          language_tier: nil,
          language_translated_keys: 0,
          language_total_keys: 0
        }
    end
  end

  defp search_index do
    case :persistent_term.get({__MODULE__, :language_search}, nil) do
      nil ->
        entries =
          Enum.map(read_entries(@search_file), fn entry ->
            %{name: entry["name"], type: entry["type"], code: entry["code"], label: entry["label"]}
          end)

        if entries != [] do
          :persistent_term.put({__MODULE__, :language_search}, entries)
        end

        entries

      entries ->
        entries
    end
  end

  defp tier(code) do
    case Map.fetch(translatable(), code) do
      {:ok, entry} -> entry.tier
      :error -> "mapped"
    end
  end

  defp catalog do
    load(@catalog_file, :language_catalog, fn entry ->
      %{
        code: entry["code"],
        name: entry["name"],
        speakers: entry["speakers"] || 0,
        status: entry["status"],
        translated_keys: entry["translated_keys"] || 0,
        total_keys: entry["total_keys"] || 0
      }
    end)
  end

  defp translatable do
    load(@translatable_file, :language_translatable, fn entry ->
      %{code: entry["code"], tier: entry["tier"]}
    end)
  end

  defp load(relative, cache_key, mapper) do
    case :persistent_term.get({__MODULE__, cache_key}, nil) do
      nil ->
        entries =
          relative
          |> read_entries()
          |> Map.new(fn entry ->
            mapped = mapper.(entry)
            {String.downcase(mapped.code), mapped}
          end)

        if map_size(entries) > 0 do
          :persistent_term.put({__MODULE__, cache_key}, entries)
        end

        entries

      entries ->
        entries
    end
  end

  defp read_entries(relative) do
    candidates = [
      Path.join([Application.app_dir(:a_elite_estrangeira, "priv"), relative]),
      Path.join(File.cwd!(), relative)
    ]

    Enum.find_value(candidates, [], fn path ->
      case File.read(path) do
        {:ok, body} ->
          case Jason.decode(body) do
            {:ok, entries} when is_list(entries) -> entries
            _ -> nil
          end

        {:error, _reason} ->
          nil
      end
    end)
  end
end
