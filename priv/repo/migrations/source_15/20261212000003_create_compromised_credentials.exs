# ------------------------------------------------------------------------------
# 3. MIGRATION: Compromised Credentials (passwords.txt & unique_passwords.txt)
# File: priv/repo/migrations/20261212000003_create_compromised_credentials.exs
# ------------------------------------------------------------------------------
defmodule AEliteEstrangeira.Repo.Migrations.Source15.CreateCompromisedCredentials do
  use Ecto.Migration

  def change do
    create table(:source_15_compromised_credentials) do
      add :host_hwid_hash, :string, null: false
      add :target_url, :string
      add :username_hash, :string
      add :password_hash, :string, null: false
      add :password_entropy, :float
      add :is_corporate_domain, :boolean, default: false

      timestamps()
    end

    create index(:source_15_compromised_credentials, [:host_hwid_hash])
    create index(:source_15_compromised_credentials, [:username_hash])
    create index(:source_15_compromised_credentials, [:is_corporate_domain])
  end
end
