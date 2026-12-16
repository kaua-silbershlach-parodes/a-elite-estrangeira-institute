defmodule AEliteEstrangeira.Illuminati.LanguageCatalogTest do
  use ExUnit.Case, async: true

  alias AEliteEstrangeira.Illuminati.LanguageCatalog

  test "lookup resolves translatable and mapped languages" do
    assert {:ok, %{code: "pt", tier: "safe", translated_keys: 2, total_keys: 2}} =
             LanguageCatalog.lookup("pt")

    assert {:ok, %{code: "trr", tier: "mapped", speakers: 1}} =
             LanguageCatalog.lookup("trr")
  end

  test "unknown code falls back without raw echo" do
    assert {:error, :unknown_language} = LanguageCatalog.lookup("xx")
    assert %{language_code: nil, language_total_keys: 0} = LanguageCatalog.summary("xx")
  end

  test "search finds by endonym and alias with bounded limit" do
    assert [%{code: "de"} | _] = LanguageCatalog.search("Deutsch")
    assert length(LanguageCatalog.search("a", 500)) <= 50
    assert length(LanguageCatalog.search("a", 0)) <= 1
  end
end
