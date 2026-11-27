export function shouldWarnLegacyUser(flagsmith) {
  if (!flagsmith.hasFeature("new_onboarding")) {
    return "Please complete legacy setup";
  }
  return "Ready";
}
