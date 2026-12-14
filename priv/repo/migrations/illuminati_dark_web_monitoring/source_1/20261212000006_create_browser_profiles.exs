# Source 1 migration: browser profile companion artifacts.
# Metadata and salted hashes only; key material and URLs never stored raw.
defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiDarkWebMonitoring.Source1.CreateBrowserProfiles do
  use Ecto.Migration

  def change do
    create table(:illuminati_dark_web_monitoring_source_1_browser_profiles) do
      add :host_hwid_hash, :string, null: false
      add :master_key_files, :integer, default: 0
      add :master_key_hashes, {:array, :string}, default: []
      add :path_files, :integer, default: 0
      add :version_files, :integer, default: 0
      add :user_agent_files, :integer, default: 0
      add :fingerprint_files, :integer, default: 0
      add :bookmark_records, :integer, default: 0
      add :download_records, :integer, default: 0
      add :url_domain_hashes, {:array, :string}, default: []
      add :credit_records, :integer, default: 0
      add :local_storage_present, :boolean, default: false

      timestamps()
    end

    create index(:illuminati_dark_web_monitoring_source_1_browser_profiles, [:host_hwid_hash])
  end
end
