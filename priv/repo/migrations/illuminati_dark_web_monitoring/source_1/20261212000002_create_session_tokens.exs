# ------------------------------------------------------------------------------
# 2. MIGRATION: Session Tokens (Cookies / Netscape Log)
# File: priv/repo/migrations/illuminati_dark_web_monitoring/source_1/20261212000002_create_session_tokens.exs
# ------------------------------------------------------------------------------
defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiDarkWebMonitoring.Source1.CreateSessionTokens do
  use Ecto.Migration

  def change do
    create table(:illuminati_dark_web_monitoring_source_1_session_tokens) do
      add :host_hwid_hash, :string, null: false
      add :domain, :string, null: false
      add :include_subdomains, :boolean, default: false
      add :path, :string, default: "/"
      add :secure, :boolean, default: true
      add :expiration, :bigint
      add :name, :string, null: false
      add :value, :text, default: "[REDACTED_PRIVACY_BY_DESIGN]"
      add :token_hash, :string, null: false
      add :entropy, :float
      add :category, :string
      add :status, :string, default: "PENDING_REVOCATION"

      timestamps()
    end

    create index(:illuminati_dark_web_monitoring_source_1_session_tokens, [:host_hwid_hash])
    create index(:illuminati_dark_web_monitoring_source_1_session_tokens, [:domain])
    create index(:illuminati_dark_web_monitoring_source_1_session_tokens, [:token_hash])
    create index(:illuminati_dark_web_monitoring_source_1_session_tokens, [:category])
    create index(:illuminati_dark_web_monitoring_source_1_session_tokens, [:status])
  end
end
