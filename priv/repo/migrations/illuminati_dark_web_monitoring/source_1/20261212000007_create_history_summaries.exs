# Source 1 migration: browser history summaries.
# Counts and salted domain hashes only; raw URLs never stored.
defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiDarkWebMonitoring.Source1.CreateHistorySummaries do
  use Ecto.Migration

  def change do
    create table(:illuminati_dark_web_monitoring_source_1_history_summaries) do
      add :host_hwid_hash, :string, null: false
      add :total_lines, :integer, default: 0
      add :url_records, :integer, default: 0
      add :unique_domain_hashes, {:array, :string}, default: []
      add :https_records, :integer, default: 0
      add :http_records, :integer, default: 0

      timestamps()
    end

    create index(:illuminati_dark_web_monitoring_source_1_history_summaries, [:host_hwid_hash])
  end
end
