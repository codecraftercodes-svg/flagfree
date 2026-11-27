// Promo banner helper for integrated demo
export function getPromoMessage(flagsmith) {
  if (flagsmith.hasFeature("legacy_promo")) {
    return "Spring Promo Active";
  } else {
    return "Standard Pricing";
  }
}
