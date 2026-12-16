# ------------------------------------------------------------------------------
# 4. MIGRATION: Domain Detect Summaries
# File: priv/repo/migrations/illuminati_dwb_monitoring/source_1/20261212000004_create_domain_detect_summaries.exs
# ------------------------------------------------------------------------------
defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiDwbMonitoring.Source1.CreateDomainDetectSummaries do
  use Ecto.Migration

  def change do
    create table(:illuminati_dwb_monitoring_source_1_domain_detect_summaries) do
      add :host_hwid_hash, :string, null: false
      add :is_crypto_target, :boolean, default: false
      add :is_banking_target, :boolean, default: false
      add :detected_domain_hashes, {:array, :string}, default: []

      timestamps()
    end

    create index(:illuminati_dwb_monitoring_source_1_domain_detect_summaries, [:host_hwid_hash])
    create index(:illuminati_dwb_monitoring_source_1_domain_detect_summaries, [:is_crypto_target])
    create index(:illuminati_dwb_monitoring_source_1_domain_detect_summaries, [:is_banking_target])
  end
end
