# Source 1 migration: account tokens.
# Placeholder, salted hash, length and entropy only.
defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiDarkWebMonitoring.Source1.CreateAccountTokens do
  use Ecto.Migration

  def change do
    create table(:illuminati_dark_web_monitoring_source_1_account_tokens) do
      add :host_hwid_hash, :string, null: false
      add :token_hash, :string, null: false
      add :token_length, :integer, default: 0
      add :token_entropy, :float
      add :account_id_hash, :string
      add :category, :string, default: "UserIdentity"
      add :status, :string, default: "PENDING_REVOCATION"

      timestamps()
    end

    create index(:illuminati_dark_web_monitoring_source_1_account_tokens, [:host_hwid_hash])
    create index(:illuminati_dark_web_monitoring_source_1_account_tokens, [:token_hash])
    create index(:illuminati_dark_web_monitoring_source_1_account_tokens, [:status])
  end
end
