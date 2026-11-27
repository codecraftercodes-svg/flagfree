export function getShippingCost(flagsmith, baseCost) {
  let cost = baseCost;
  if (flagsmith.hasFeature("free_shipping")) {
    cost = 0;
  }
  return cost;
}
