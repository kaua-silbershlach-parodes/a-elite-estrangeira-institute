# Source 1 migration: matrix catalog census.
# Running end-to-end totals for this source; grows with each catalogued batch.
defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiDarkWebMonitoring.Source1.CreateMatrixCatalogs do
  use Ecto.Migration

  def change do
    create table(:illuminati_dark_web_monitoring_source_1_matrix_catalogs) do
      add :file_type, :string, null: false
      add :patterns, :integer, default: 0
      add :files, :bigint, default: 0
      add :bytes, :bigint, default: 0
      add :extension, :string
      add :parser_module, :string

      timestamps()
    end

    create index(:illuminati_dark_web_monitoring_source_1_matrix_catalogs, [:file_type])
    create index(:illuminati_dark_web_monitoring_source_1_matrix_catalogs, [:extension])
  end
end
