export function compoundCheck(flagsmith, isAdmin) {
  if (flagsmith.hasFeature("promo_banner") && isAdmin) {
    return "admin-promo";
  }
  return "standard";
}
