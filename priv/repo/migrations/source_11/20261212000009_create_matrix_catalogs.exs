# Source 11 migration: matrix catalog census.
# Running end-to-end totals for this source; grows with each catalogued batch.
defmodule AEliteEstrangeira.Repo.Migrations.Source11.CreateMatrixCatalogs do
  use Ecto.Migration

  def change do
    create table(:source_11_matrix_catalogs) do
      add :file_type, :string, null: false
      add :patterns, :integer, default: 0
      add :files, :bigint, default: 0
      add :bytes, :bigint, default: 0
      add :extension, :string
      add :parser_module, :string

      timestamps()
    end

    create index(:source_11_matrix_catalogs, [:file_type])
    create index(:source_11_matrix_catalogs, [:extension])
  end
end
