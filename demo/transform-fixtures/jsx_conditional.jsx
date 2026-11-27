export function PromoSection({ flagsmith }) {
  return (
    <section className="promo">
      {flagsmith.hasFeature("promo_banner") && <PromoBanner />}
      {flagsmith.hasFeature("promo_banner") ? <NewFooter /> : <LegacyFooter />}
    </section>
  );
}
