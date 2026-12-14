defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiWritingEngine.CreateDocuments do
  use Ecto.Migration

  def change do
    create table(:illuminati_writing_engine_documents) do
      add :title_hash, :string, null: false
      add :status, :string, null: false, default: "observed"
      add :words_count, :integer, default: 0

      timestamps()
    end

    create index(:illuminati_writing_engine_documents, [:status])
  end
end
