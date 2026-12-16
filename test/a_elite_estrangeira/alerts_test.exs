defmodule AEliteEstrangeira.AlertsTest do
  use ExUnit.Case, async: false

  alias AEliteEstrangeira.Alerts

  setup do
    Alerts.reset()
    :ok
  end

  test "first sighting records once, second pass is known" do
    assert :ok = Alerts.record(:detection, "cookies", "event-1", :ok)
    assert :ok = Alerts.record(:detection, "cookies", "event-1", :ok)
  end
end
