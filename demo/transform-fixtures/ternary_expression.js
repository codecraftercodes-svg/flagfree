export function getCheckoutButtonLabel(flagsmith) {
  return flagsmith.hasFeature("express_checkout") ? "Buy Now" : "Checkout";
}
