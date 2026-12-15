defmodule AEliteEstrangeiraWeb.BrowserOpener do
  @moduledoc """
  Desktop shell bridge contract owned by the server.

  Converted from browser_opener.js, the LiveView hook that forwards
  server events to the desktop shell over window.ipc. The hook itself
  is browser behavior and stays until the shell is replaced; this
  module owns the event names and message framing so callers push the
  exact payloads the shell expects.
  """

  @open_event "open_browser"
  @monitor_send_event "monitor_send"
  @monitor_response_event "monitor_response"
  @monitor_prefix "monitor_send\n"

  def open_event, do: @open_event
  def monitor_send_event, do: @monitor_send_event
  def monitor_response_event, do: @monitor_response_event

  @doc "IPC message for opening a URL in the shell browser."
  def open_message(url) when is_binary(url), do: url

  @doc "IPC message framing for monitor text sent to the shell."
  def monitor_message(text) when is_binary(text), do: @monitor_prefix <> text

  @doc "Push payloads matching the hook handlers."
  def open_payload(url), do: %{url: url}
  def monitor_payload(text), do: %{text: text}
end
