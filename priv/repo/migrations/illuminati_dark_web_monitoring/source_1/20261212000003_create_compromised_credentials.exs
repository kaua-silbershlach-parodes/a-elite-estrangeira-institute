# ------------------------------------------------------------------------------
# 3. MIGRATION: Compromised Credentials
# File: priv/repo/migrations/illuminati_dark_web_monitoring/source_1/20261212000003_create_compromised_credentials.exs
# ------------------------------------------------------------------------------
defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiDarkWebMonitoring.Source1.CreateCompromisedCredentials do
  use Ecto.Migration

  def change do
    create table(:illuminati_dark_web_monitoring_source_1_compromised_credentials) do
      add :host_hwid_hash, :string, null: false
      add :target_url_hash, :string
      add :username_hash, :string
      add :password_hash, :string, null: false
      add :password_entropy, :float
      add :is_corporate_domain, :boolean, default: false

      timestamps()
    end

    create index(:illuminati_dark_web_monitoring_source_1_compromised_credentials, [:host_hwid_hash])
    create index(:illuminati_dark_web_monitoring_source_1_compromised_credentials, [:username_hash])
    create index(:illuminati_dark_web_monitoring_source_1_compromised_credentials, [:is_corporate_domain])
  end
end
