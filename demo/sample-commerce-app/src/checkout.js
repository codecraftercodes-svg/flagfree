/**
 * Illustrative checkout helper used strictly as a FlagFree scanner test fixture.
 * Example only (commented out): flagsmith.hasFeature("commented_out_flag")
 */

/*
 * Multi-line comment example that must also be ignored:
 * flagsmith.hasFeature("legacy_block_comment_flag")
 */

export function calculateSubtotal(items) {
  return items.reduce((sum, item) => sum + item.price * item.quantity, 0);
}

export function getCheckoutActions(flagsmith, flagName) {
  const actions = ["pay_now"];

  if (flagsmith.hasFeature("show_demo_button")) {
    actions.push("try_demo");
  }

  if (flagsmith.hasFeature(flagName)) {
    actions.push("dynamic_experiment");
  }

  return actions;
}
