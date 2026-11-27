export function renderCheckoutBanner(flagsmith) {
  if (flagsmith.hasFeature("keep_checkout_banner")) {
    return "Free returns within 30 days";
  }
  return null;
}
