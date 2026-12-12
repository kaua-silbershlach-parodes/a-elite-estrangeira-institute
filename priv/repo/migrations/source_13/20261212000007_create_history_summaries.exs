# Source 13 migration: browser history summaries.
# Counts and salted domain hashes only; raw URLs never stored.
defmodule AEliteEstrangeira.Repo.Migrations.Source13.CreateHistorySummaries do
  use Ecto.Migration

  def change do
    create table(:source_13_history_summaries) do
      add :host_hwid_hash, :string, null: false
      add :total_lines, :integer, default: 0
      add :url_records, :integer, default: 0
      add :unique_domain_hashes, {:array, :string}, default: []
      add :https_records, :integer, default: 0
      add :http_records, :integer, default: 0

      timestamps()
    end

    create index(:source_13_history_summaries, [:host_hwid_hash])
  end
end
