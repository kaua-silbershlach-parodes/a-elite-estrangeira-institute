defmodule AEliteEstrangeira.Repo.Migrations.IlluminatiWhatsAppLeads.CreateLeads do
  use Ecto.Migration

  def change do
    create table(:illuminati_whatsapp_leads_leads) do
      add :contact_hash, :string, null: false
      add :status, :string, null: false, default: "observed"
      add :messages_count, :integer, default: 0

      timestamps()
    end

    create index(:illuminati_whatsapp_leads_leads, [:status])
  end
end
