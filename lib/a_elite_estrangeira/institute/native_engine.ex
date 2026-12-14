defmodule AEliteEstrangeira.Institute.NativeEngine do
  @moduledoc """
  Native detection engine bindings.

  Every parser returns redacted metadata, counts and salted hashes only.
  Raw session values, passwords and identifiers never cross this boundary.
  """

  use Rustler,
    otp_app: :a_elite_estrangeira,
    crate: :illuminati_dark_web_monitoring,
    path: "native/illuminati_dark_web_monitoring"

  def calculate_entropy_nif(_input), do: :erlang.nif_error(:nif_not_loaded)
  def parse_telemetry_file_nif(_content), do: :erlang.nif_error(:nif_not_loaded)
  def parse_netscape_log_nif(_content, _salt), do: :erlang.nif_error(:nif_not_loaded)

  def parse_passwords_log_nif(_content, _salt, _corporate_domain),
    do: :erlang.nif_error(:nif_not_loaded)

  def parse_unique_passwords_log_nif(_content, _salt), do: :erlang.nif_error(:nif_not_loaded)
  def parse_domain_detect_nif(_content, _salt), do: :erlang.nif_error(:nif_not_loaded)

  def parse_autofill_nif(_content, _salt, _corporate_domain),
    do: :erlang.nif_error(:nif_not_loaded)

  def parse_google_accounts_nif(_content, _salt), do: :erlang.nif_error(:nif_not_loaded)
  def parse_notice_nif(_content), do: :erlang.nif_error(:nif_not_loaded)
  def detect_convergence_nif(_paths, _salt), do: :erlang.nif_error(:nif_not_loaded)
  def parse_logins_json_nif(_content, _salt), do: :erlang.nif_error(:nif_not_loaded)
  def classify_matrix_family_nif(_subfolders), do: :erlang.nif_error(:nif_not_loaded)

  def summarize_browser_artifact_nif(_category, _content, _salt),
    do: :erlang.nif_error(:nif_not_loaded)

  def parse_history_nif(_content, _salt), do: :erlang.nif_error(:nif_not_loaded)

  def inventory_app_artifacts_nif(_paths, _sizes, _salt),
    do: :erlang.nif_error(:nif_not_loaded)

  def summarize_host_variant_nif(_file_name, _content), do: :erlang.nif_error(:nif_not_loaded)
  def classify_file_type_nif(_path), do: :erlang.nif_error(:nif_not_loaded)
end
