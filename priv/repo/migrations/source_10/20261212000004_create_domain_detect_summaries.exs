# ------------------------------------------------------------------------------
# 4. MIGRATION: Domain Detect Summaries (domain detect.txt)
# File: priv/repo/migrations/20261212000004_create_domain_detect_summaries.exs
# ------------------------------------------------------------------------------
defmodule AEliteEstrangeira.Repo.Migrations.Source10.CreateDomainDetectSummaries do
  use Ecto.Migration

  def change do
    create table(:source_10_domain_detect_summaries) do
      add :host_hwid_hash, :string, null: false
      add :is_crypto_target, :boolean, default: false
      add :is_banking_target, :boolean, default: false
      add :detected_domains, {:array, :string}, default: []

      timestamps()
    end

    create index(:source_10_domain_detect_summaries, [:host_hwid_hash])
    create index(:source_10_domain_detect_summaries, [:is_crypto_target])
    create index(:source_10_domain_detect_summaries, [:is_banking_target])
  end
end
