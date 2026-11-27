// Header comment must remain intact
export function getGreeting(flagsmith) {
  // Comment before flag check
  if (flagsmith.hasFeature("promo_banner")) {
    return "Welcome to our spring sale!";
  } else {
    return "Welcome!";
  }
}
