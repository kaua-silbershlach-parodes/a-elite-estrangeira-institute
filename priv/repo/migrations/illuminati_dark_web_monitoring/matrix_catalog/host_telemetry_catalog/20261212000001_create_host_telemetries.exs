# ------------------------------------------------------------------------------
# 1. MIGRATION: Host Telemetries
# File: priv/repo/migrations/illuminati_dark_web_monitoring/source_1/20261212000001_create_host_telemetries.exs
# ------------------------------------------------------------------------------
defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiDarkWebMonitoring.Source1.CreateHostTelemetries do
  use Ecto.Migration

  def change do
    create table(:illuminati_dark_web_monitoring_source_1_host_telemetries) do
      add :hwid_hash, :string, null: false
      add :machine_id_hash, :string
      add :guid_hash, :string
      add :country_hash, :string
      add :malware_version_hash, :string
      add :os_edition_hash, :string
      add :antivirus_hash, :string
      add :is_enterprise_os, :boolean, default: false
      add :is_high_risk_malware_in_temp, :boolean, default: false
      add :running_processes_count, :integer, default: 0
      add :installed_software_count, :integer, default: 0

      timestamps()
    end

    create unique_index(:illuminati_dark_web_monitoring_source_1_host_telemetries, [:hwid_hash])
    create index(:illuminati_dark_web_monitoring_source_1_host_telemetries, [:is_enterprise_os])
    create index(:illuminati_dark_web_monitoring_source_1_host_telemetries, [:is_high_risk_malware_in_temp])
  end
end
