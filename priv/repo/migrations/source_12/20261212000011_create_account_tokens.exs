# Source 12 migration: account tokens.
# Placeholder, salted hash, length and entropy only.
defmodule AEliteEstrangeira.Repo.Migrations.Source12.CreateAccountTokens do
  use Ecto.Migration

  def change do
    create table(:source_12_account_tokens) do
      add :host_hwid_hash, :string, null: false
      add :token_hash, :string, null: false
      add :token_length, :integer, default: 0
      add :token_entropy, :float
      add :account_id_hash, :string
      add :category, :string, default: "UserIdentity"
      add :status, :string, default: "PENDING_REVOCATION"

      timestamps()
    end

    create index(:source_12_account_tokens, [:host_hwid_hash])
    create index(:source_12_account_tokens, [:token_hash])
    create index(:source_12_account_tokens, [:status])
  end
end
