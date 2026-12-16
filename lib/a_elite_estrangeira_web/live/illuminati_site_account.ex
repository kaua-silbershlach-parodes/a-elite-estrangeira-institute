defmodule AEliteEstrangeiraWeb.IlluminatiSiteAccount do
  @moduledoc """
  Account controller state owned by the server.

  Converted from illuminati-site-account.js (11,191 lines, minified, with large
  built-in translation tables). The script exposes window.IlluminatiSiteAccount
  with a single mount(page) entry, auto-mounts a .page[data-account]
  element on DOMContentLoaded, and drives the sign-in, registration,
  child-consent, company and recovery forms inside the account shell.

  This module owns the endpoints, form/view names, storage key and
  validation rules as data and pure functions. Form rendering, focus
  management, dialogs, language list behavior and the translation
  tables remain browser behavior until account pages render from the
  server; no credential values are stored here.
  """

  @language_key "elite-account-language"
  @signup_tipos ["pessoal", "crianca", "empresa"]

  @endpoints %{
    session: "/auth/session",
    login: "/auth/login",
    register: "/auth/register",
    child: "/auth/child",
    recover: "/auth/recover",
    logout: "/auth/logout"
  }

  @forms [
    "account-form",
    "basic-form",
    "company-form",
    "child-consent",
    "dependent-intro",
    "recovery-form",
    "reset-password"
  ]

  @actions [
    "sign-in",
    "register",
    "sign-out",
    "return",
    "open-dialog",
    "close-dialog",
    "session-actions",
    "account-dialog",
    "account-language",
    "current-language",
    "language"
  ]

  def language_key, do: @language_key
  def signup_tipos, do: @signup_tipos
  def endpoints, do: @endpoints
  def endpoint(name), do: Map.get(@endpoints, name)
  def forms, do: @forms
  def actions, do: @actions

  @doc """
  Identifier validation mirroring the script: an email address, or a
  phone number with 8-15 digits when international (+) and 10-11
  digits otherwise. Returns :ok or an error tag; message text stays
  with the view layer.
  """
  def validate_identifier(value) when is_binary(value) do
    trimmed = String.trim(value)
    digits = String.replace(trimmed, ~r/\D/, "")

    cond do
      trimmed == "" -> {:error, :required}
      phone?(trimmed, digits) -> :ok
      email?(trimmed) -> :ok
      true -> {:error, :invalid}
    end
  end

  def validate_identifier(_value), do: {:error, :required}

  defp phone?(value, digits) do
    if Regex.match?(~r/^[+\d(][\d ().-]*$/, value) do
      len = String.length(digits)

      if String.starts_with?(value, "+") do
        len >= 8 and len <= 15
      else
        len in 10..11
      end
    else
      false
    end
  end

  defp email?(value), do: Regex.match?(~r/^[^@\s]+@[^@]+\.[^@]+$/, value)

  @doc "Password confirmation rule from the recovery form."
  def passwords_match?(password, confirmation)
      when is_binary(password) and is_binary(confirmation) do
    password != "" and password == confirmation
  end

  def passwords_match?(_password, _confirmation), do: false

  @doc """
  Post-auth redirect guard from the script: only same-origin absolute
  paths are accepted.
  """
  def safe_redirect(path) when is_binary(path) do
    if String.starts_with?(path, "/") and not String.starts_with?(path, "//") do
      {:ok, path}
    else
      :error
    end
  end

  def safe_redirect(_path), do: :error

  @doc "Session flow: a CSRF token is fetched from the session endpoint first."
  def flow, do: [:fetch_session_csrf, :submit_form, :follow_redirect]
end
