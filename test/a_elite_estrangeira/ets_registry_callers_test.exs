defmodule AEliteEstrangeira.EtsRegistryCallersTest do
  use ExUnit.Case, async: false

  alias AEliteEstrangeira.{Backpressure, EtsRegistry}
  alias AEliteEstrangeiraWeb.{IlluminatiCareerControlLive, IlluminatiWhatsAppLeadsLive}

  setup do
    _ = EtsRegistry.reset(EtsRegistry)
    :ok
  end

  test "backpressure mirrors accepted and shed counters to ETS" do
    Backpressure.set_limit(:ets_test_op, 1)
    assert :ok = Backpressure.check(:ets_test_op)
    assert {:shed, _} = Backpressure.check(:ets_test_op)
    assert EtsRegistry.count(EtsRegistry, "backpressure:ets_test_op:accepted") == 1
    assert EtsRegistry.count(EtsRegistry, "backpressure:ets_test_op:shed") == 1
    Backpressure.reset(:ets_test_op)
  end

  test "career dedupe guard" do
    assert :new = IlluminatiCareerControlLive.mark_application("dest-a", "resume-1")
    assert :duplicate = IlluminatiCareerControlLive.mark_application("dest-a", "resume-1")
    assert :new = IlluminatiCareerControlLive.mark_application("dest-a", "resume-2")
  end

  test "whatsapp dedupe guard" do
    assert :new = IlluminatiWhatsAppLeadsLive.mark_lead("contact-a")
    assert :duplicate = IlluminatiWhatsAppLeadsLive.mark_lead("contact-a")
    assert :new = IlluminatiWhatsAppLeadsLive.mark_lead("contact-b")
  end
end
